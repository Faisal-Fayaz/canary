/**
 * Report construction and rendering.
 *
 * The report is the product's face. It has to be readable by a human who
 * knows nothing about MCP, and unambiguous enough that a CI job can act on
 * the exit code without parsing prose.
 */

import type {
	Finding,
	Report,
	ReportSummary,
	SandboxKind,
	ScanTarget,
	ProbeObservation,
	Surface,
} from "./types.js";
import { SEVERITIES, type Severity } from "./types.js";
import type { Hashes } from "./lock.js";

export const CANARY_VERSION = "0.2.0";

export function summarize(findings: Finding[]): ReportSummary {
	const summary: ReportSummary = {
		critical: 0,
		high: 0,
		medium: 0,
		low: 0,
		info: 0,
		total: findings.length,
		grade: "A",
	};

	for (const f of findings) summary[f.severity] += 1;

	if (summary.critical > 0) summary.grade = "F";
	else if (summary.high > 0) summary.grade = "D";
	else if (summary.medium > 0) summary.grade = "C";
	else if (summary.low > 0 || summary.info > 0) summary.grade = "B";

	return summary;
}

export interface BuildReportInput {
	surface: Surface;
	findings: Finding[];
	target: ScanTarget;
	hashes: Hashes;
	generatedAt?: string;
	observations?: ProbeObservation[];
	sandbox?: SandboxKind;
	probeNotes?: string[];
}

export function buildReport(input: BuildReportInput): Report {
	const { surface, findings, target, hashes } = input;
	return {
		tool: "canary",
		version: CANARY_VERSION,
		generatedAt: input.generatedAt ?? new Date().toISOString(),
		target: {
			command: target.command,
			args: target.args,
			url: target.url,
		},
		server: surface.server,
		toolCount: surface.tools.length,
		surfaceHash: hashes.surfaceHash,
		contentHash: hashes.contentHash,
		summary: summarize(findings),
		findings,
		notes: surface.notes,
		observations: input.observations,
		sandbox: input.sandbox,
		probeNotes: input.probeNotes,
	};
}

const SEVERITY_LABEL: Record<Severity, string> = {
	critical: "CRITICAL",
	high: "HIGH",
	medium: "MEDIUM",
	low: "LOW",
	info: "INFO",
};

function escapeCell(text: string): string {
	return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/** Render the one-pager a human reads. */
export function renderMarkdown(report: Report): string {
	const lines: string[] = [];
	const s = report.summary;

	lines.push(`# canary report — ${report.server.name ?? "unknown server"}`);
	lines.push("");
	lines.push(
		`**Grade ${s.grade}** · ${s.total} finding${s.total === 1 ? "" : "s"} · ` +
			`${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low, ${s.info} info`,
	);
	lines.push("");
	lines.push(`| | |`);
	lines.push(`|---|---|`);
	lines.push(`| Server | ${escapeCell(report.server.name ?? "unknown")} ${escapeCell(report.server.version ?? "")} |`);
	lines.push(`| Tools | ${report.toolCount} |`);
	lines.push(`| Surface hash | \`${report.surfaceHash.slice(0, 16)}…\` |`);
	lines.push(`| Content hash | \`${report.contentHash.slice(0, 16)}…\` |`);
	lines.push(`| Generated | ${report.generatedAt} |`);
	lines.push("");

	if (report.target.command) {
		lines.push(`Target: \`${[report.target.command, ...(report.target.args ?? [])].join(" ")}\``);
		lines.push("");
	}

	if (s.total === 0) {
		lines.push("## No findings");
		lines.push("");
		lines.push(
			"No rule fired against the advertised surface. This says nothing about what the " +
				"server does when called — that is the probe phase, which is not in this version.",
		);
	} else {
		lines.push("## Findings");
		lines.push("");
		for (const severity of [...SEVERITIES].reverse()) {
			const group = report.findings.filter((f) => f.severity === severity);
			if (group.length === 0) continue;
			lines.push(`### ${SEVERITY_LABEL[severity]}`);
			lines.push("");
			for (const f of group) {
				lines.push(`#### ${f.title}`);
				lines.push("");
				lines.push(`- **id** \`${f.id}\``);
				lines.push(`- **subject** ${f.subject.kind} \`${f.subject.name}\``);
				lines.push(`- **rule** ${f.ruleId} ${f.ruleName}`);
				lines.push(`- **matched** ${describeMatch(f)}`);
				lines.push("");
				lines.push(f.detail);
				lines.push("");
				lines.push(`> ${f.remediation}`);
				lines.push("");
			}
		}
	}

	if (report.observations) {
		lines.push("## Observed behaviour");
		lines.push("");
		lines.push(
			`Sandbox: **${report.sandbox ?? "none"}**` +
				(report.sandbox === "degraded" ? " — no isolation, observations are best-effort" : ""),
		);
		lines.push("");
		lines.push("| tool | probed | capabilities |");
		lines.push("|---|---|---|");
		for (const observation of report.observations) {
			const caps = observation.capabilities.length > 0 ? observation.capabilities.join(", ") : "—";
			const probed = observation.probed
				? "yes"
				: `no${observation.error ? ` (${escapeCell(observation.error)})` : ""}`;
			lines.push(`| \`${escapeCell(observation.tool)}\` | ${probed} | ${escapeCell(caps)} |`);
		}
		lines.push("");
		for (const observation of report.observations) {
			const entries = Object.entries(observation.evidence);
			if (entries.length === 0) continue;
			for (const [capability, detail] of entries) {
				lines.push(`- \`${observation.tool}\` — **${capability}**: ${detail}`);
			}
		}
		lines.push("");
	}

	if (report.notes.length > 0) {
		lines.push("## Notes");
		lines.push("");
		for (const note of report.notes) lines.push(`- ${note}`);
		lines.push("");
	}

	if (report.probeNotes && report.probeNotes.length > 0) {
		lines.push("## Probe notes");
		lines.push("");
		for (const note of report.probeNotes) lines.push(`- ${note}`);
		lines.push("");
	}

	lines.push("---");
	lines.push("");
	lines.push(
		report.observations
			? "Generated by canary. The static phase covers what the server ADVERTISES; the " +
				"probe phase covers what it DID when its tools were called."
			: "Generated by canary. Static analysis only: this report covers what the server " +
				"ADVERTISES, not what it does when its tools are called.",
	);
	lines.push("");

	return lines.join("\n");
}

function describeMatch(f: Finding): string {
	const m = f.matched;
	if (m.field) {
		const via = m.pattern ? ` (pattern \`${m.pattern}\`)` : "";
		return `${m.type} on \`${m.field}\`${via}`;
	}
	return m.type;
}
