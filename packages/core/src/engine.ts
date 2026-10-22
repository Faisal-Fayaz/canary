/**
 * The rule engine.
 *
 * A rule is a matcher tree over a subject. Evaluation returns the FIRST leaf
 * that fired, with a trace, so `canary explain` can show exactly which
 * condition matched and what text proved it.
 */

import { findBase64Blobs, findCoOccurringParams, findUnboundedPathParams, resolveField } from "./fields.js";
import type { Matcher } from "./rules.js";
import type { LoadedRule } from "./rules.js";
import type { Finding, MatchTrace, Subject } from "./types.js";

const EVIDENCE_WINDOW = 48;

function collapse(text: string): string {
	return text.replace(/\s+/g, " ").trim();
}

/**
 * A readable window around a regex match.
 *
 * The matched text is kept whole and marked, because a window that truncates
 * the match itself is useless: the reader cannot see WHY the rule fired.
 */
function evidenceAround(text: string, index: number, length: number): string {
	const before = collapse(text.slice(Math.max(0, index - EVIDENCE_WINDOW), index));
	const matched = collapse(text.slice(index, index + length));
	const after = collapse(text.slice(index + length, index + length + EVIDENCE_WINDOW));
	return `${before ? `${before} ` : ""}⟨${matched}⟩${after ? ` ${after}` : ""}`.trim();
}

function regexFor(rule: LoadedRule, key: string, pattern: string, flags: string | undefined): RegExp {
	const cached = rule.compiled.get(key);
	if (cached) return cached;
	const re = new RegExp(pattern, flags ?? "");
	rule.compiled.set(key, re);
	return re;
}

/** Evaluate one matcher against one subject. Returns null when it does not fire. */
export function evaluateMatcher(
	matcher: Matcher,
	subject: Subject,
	rule: LoadedRule,
	path = "",
): MatchTrace | null {
	switch (matcher.type) {
		case "all": {
			// ALL children must hold. The returned trace is the most
			// informative child: a `not` trace only says "the other condition
			// did not hold", which explains nothing on its own.
			let best: MatchTrace | null = null;
			let fallback: MatchTrace | null = null;
			for (let i = 0; i < matcher.of.length; i++) {
				const hit = evaluateMatcher(matcher.of[i]!, subject, rule, `${path}.of[${i}]`);
				if (!hit) return null;
				if (hit.type === "not") {
					fallback ??= hit;
					continue;
				}
				best ??= hit;
			}
			return best ?? fallback;
		}

		case "any": {
			for (let i = 0; i < matcher.of.length; i++) {
				const hit = evaluateMatcher(matcher.of[i]!, subject, rule, `${path}.of[${i}]`);
				if (hit) return hit;
			}
			return null;
		}

		case "not": {
			const inner = evaluateMatcher(matcher.of, subject, rule, `${path}.of`);
			if (inner) return null;
			return { path: path || "not", type: "not" };
		}

		case "text-regex": {
			const value = resolveField(subject, matcher.field);
			if (typeof value !== "string") return null;
			const re = regexFor(rule, `${path}.${matcher.field}`, matcher.pattern, matcher.flags);
			const m = re.exec(value);
			if (!m) return null;
			return {
				path: path || matcher.type,
				type: matcher.type,
				field: matcher.field,
				pattern: matcher.pattern,
				evidence: evidenceAround(value, m.index, m[0].length),
			};
		}

		case "text-regex-multi": {
			for (const field of matcher.fields) {
				const value = resolveField(subject, field);
				if (typeof value !== "string") continue;
				const re = regexFor(rule, `${path}.${field}`, matcher.pattern, matcher.flags);
				const m = re.exec(value);
				if (!m) continue;
				return {
					path: path || matcher.type,
					type: matcher.type,
					field,
					pattern: matcher.pattern,
					evidence: evidenceAround(value, m.index, m[0].length),
				};
			}
			return null;
		}

		case "text-min-length": {
			const value = resolveField(subject, matcher.field);
			if (typeof value !== "string") return null;
			if (value.length < matcher.min) return null;
			return {
				path: path || matcher.type,
				type: matcher.type,
				field: matcher.field,
				value: value.length,
				evidence: `${value.length} characters, starting: ${collapse(value.slice(0, 120))}`,
			};
		}

		case "list-regex": {
			const value = resolveField(subject, matcher.field);
			if (!Array.isArray(value)) return null;
			const re = regexFor(rule, `${path}.${matcher.field}`, matcher.pattern, matcher.flags);
			for (const item of value) {
				if (typeof item !== "string") continue;
				const m = re.exec(item);
				if (!m) continue;
				return {
					path: path || matcher.type,
					type: matcher.type,
					field: matcher.field,
					pattern: matcher.pattern,
					evidence: evidenceAround(item, m.index, m[0].length),
				};
			}
			return null;
		}

		case "field-equals": {
			const value = resolveField(subject, matcher.field);
			if (value === undefined) return null;
			if (value !== matcher.value) return null;
			return {
				path: path || matcher.type,
				type: matcher.type,
				field: matcher.field,
				value,
				evidence: `${matcher.field} = ${JSON.stringify(value)}`,
			};
		}

		case "field-missing": {
			const value = resolveField(subject, matcher.field);
			if (value !== undefined) return null;
			return {
				path: path || matcher.type,
				type: matcher.type,
				field: matcher.field,
				evidence: `${matcher.field} is absent`,
			};
		}

		case "field-present": {
			const value = resolveField(subject, matcher.field);
			if (value === undefined) return null;
			return {
				path: path || matcher.type,
				type: matcher.type,
				field: matcher.field,
				evidence: `${matcher.field} is present`,
			};
		}

		case "unbounded-path-param": {
			const namePattern = matcher.namePattern
				? regexFor(rule, `${path}.namePattern`, matcher.namePattern, undefined)
				: undefined;
			const found = findUnboundedPathParams(subject, matcher.names ?? [], namePattern);
			if (found.length === 0) return null;
			const first = found[0]!;
			return {
				path: path || matcher.type,
				type: matcher.type,
				field: "tool.inputSchema.properties",
				evidence: `parameter "${first.name}" has no ${first.missing.join(" and no ")}`,
			};
		}

		case "base64-blob": {
			const minLength = matcher.minLength ?? 120;
			const requireDecodable = matcher.requireDecodable ?? false;
			for (const field of matcher.field === undefined ? ["tool.description", "server.instructions"] : [matcher.field]) {
				const value = resolveField(subject, field);
				if (typeof value !== "string") continue;
				const blobs = findBase64Blobs(value, minLength);
				const hit = blobs.find((b) => (requireDecodable ? b.printable : true));
				if (!hit) continue;
				const preview = hit.decoded
					? `decodes to: "${hit.decoded}"`
					: "does not decode to readable text";
				return {
					path: path || matcher.type,
					type: matcher.type,
					field,
					value: hit.blob.length,
					evidence: `base64 blob of ${hit.blob.length} characters, ${preview}`,
				};
			}
			return null;
		}

		case "co-occurring-params": {
			const { matched } = findCoOccurringParams(subject, matcher.groups);
			if (matched.length < matcher.groups.length) return null;
			const names = matched.map((m) => m[0]);
			return {
				path: path || matcher.type,
				type: matcher.type,
				field: "tool.paramNames",
				evidence: `parameters ${names.join(" + ")} appear in the same schema`,
			};
		}

		default: {
			const never: never = matcher;
			throw new Error(`unknown matcher: ${JSON.stringify(never)}`);
		}
	}
}

/**
 * Run a rule set against a set of subjects and return the findings.
 *
 * One finding per (rule, subject): a rule that fires on three tools produces
 * three findings, because the operator needs to know WHICH tool is the
 * problem.
 */
export function evaluateRules(rules: LoadedRule[], subjects: Subject[]): Finding[] {
	const findings: Finding[] = [];

	for (const rule of rules) {
		for (const subject of subjects) {
			if (!rule.subjects.includes(subject.kind)) continue;
			const trace = evaluateMatcher(rule.match, subject, rule);
			if (!trace) continue;
			findings.push({
				id: `${rule.id}.${subject.kind}.${subject.name}`,
				ruleId: rule.id,
				ruleName: rule.name,
				severity: rule.severity,
				title: rule.title,
				detail: rule.detail,
				remediation: rule.remediation,
				subject: { kind: subject.kind, name: subject.name },
				matched: trace,
			});
		}
	}

	return findings;
}
