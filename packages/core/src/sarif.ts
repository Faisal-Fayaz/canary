/**
 * SARIF 2.1.0 reporter.
 *
 * SARIF is what GitHub code scanning consumes. A security tool that cannot
 * emit SARIF cannot put its findings in a pull request, and a finding that
 * lives only in a terminal is a finding nobody fixes.
 */

import type { Report, Severity } from "./types.js";

const SARIF_LEVEL: Record<Severity, "note" | "warning" | "error"> = {
	info: "note",
	low: "note",
	medium: "warning",
	high: "error",
	critical: "error",
};

/** SARIF needs a URI for the artifact a finding is attached to. */
function artifactUri(report: Report): string {
	if (report.target.command) {
		return [report.target.command, ...(report.target.args ?? [])].join(" ");
	}
	return report.target.url ?? "mcp-server";
}

export function toSarif(report: Report): unknown {
	const rules: unknown[] = [];
	const seen = new Set<string>();

	for (const finding of report.findings) {
		if (seen.has(finding.ruleId)) continue;
		seen.add(finding.ruleId);
		rules.push({
			id: finding.ruleId,
			name: finding.ruleName,
			shortDescription: { text: finding.title },
			fullDescription: { text: finding.detail },
			help: { text: finding.remediation },
			defaultConfiguration: { level: SARIF_LEVEL[finding.severity] },
			properties: { severity: finding.severity },
		});
	}

	const results = report.findings.map((finding) => ({
		ruleId: finding.ruleId,
		level: SARIF_LEVEL[finding.severity],
		message: {
			text: `${finding.title} — ${finding.subject.kind} "${finding.subject.name}"${
				finding.matched.evidence ? `: ${finding.matched.evidence}` : ""
			}`,
		},
		locations: [
			{
				physicalLocation: {
					artifactLocation: { uri: artifactUri(report) },
				},
			},
		],
		properties: {
			subject: finding.subject,
			matched: finding.matched,
		},
	}));

	return {
		$schema: "https://json.schemastore.org/sarif-2.1.0.json",
		version: "2.1.0",
		runs: [
			{
				tool: {
					driver: {
						name: "canary",
						version: report.version,
						informationUri: "https://github.com/Faisal-Fayaz/canary",
						rules,
					},
				},
				results,
				properties: {
					grade: report.summary.grade,
					surfaceHash: report.surfaceHash,
					contentHash: report.contentHash,
				},
			},
		],
	};
}
