/**
 * Rule loading.
 *
 * Rules live in JSON so they can be extended without a release. A rule file
 * is validated on load: a malformed rule is an error, never a silent skip.
 */

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

import type { LoadedRule, Matcher, Rule, RuleSet } from "./rules.js";
import { SEVERITIES, type Severity } from "./types.js";

const MATCHER_TYPES = new Set([
	"all",
	"any",
	"not",
	"text-regex",
	"text-regex-multi",
	"text-min-length",
	"list-regex",
	"field-equals",
	"field-missing",
	"field-present",
	"unbounded-path-param",
	"base64-blob",
	"co-occurring-params",
]);

const SUBJECT_KINDS = new Set(["server", "tool", "prompt", "resource"]);

function fail(message: string): never {
	throw new Error(`invalid rule set: ${message}`);
}

function validateMatcher(matcher: unknown, where: string): asserts matcher is Matcher {
	if (typeof matcher !== "object" || matcher === null) fail(`${where} is not an object`);
	const m = matcher as Record<string, unknown>;
	if (typeof m.type !== "string" || !MATCHER_TYPES.has(m.type)) {
		fail(`${where} has unknown matcher type ${JSON.stringify(m.type)}`);
	}
	switch (m.type) {
		case "all":
		case "any": {
			if (!Array.isArray(m.of) || m.of.length === 0) fail(`${where}.of must be a non-empty array`);
			m.of.forEach((child, i) => validateMatcher(child, `${where}.of[${i}]`));
			return;
		}
		case "not":
			validateMatcher(m.of, `${where}.of`);
			return;
		case "text-regex":
		case "text-regex-multi": {
			if (m.type === "text-regex-multi") {
				if (!Array.isArray(m.fields) || m.fields.length === 0) {
					fail(`${where}.fields must be a non-empty array`);
				}
			} else if (typeof m.field !== "string") {
				fail(`${where}.field must be a string`);
			}
			if (typeof m.pattern !== "string") fail(`${where}.pattern must be a string`);
			try {
				new RegExp(m.pattern, typeof m.flags === "string" ? m.flags : "");
			} catch (err) {
				fail(`${where}.pattern is not a valid regex: ${(err as Error).message}`);
			}
			return;
		}
		case "list-regex": {
			if (typeof m.field !== "string") fail(`${where}.field must be a string`);
			if (typeof m.pattern !== "string") fail(`${where}.pattern must be a string`);
			try {
				new RegExp(m.pattern, typeof m.flags === "string" ? m.flags : "");
			} catch (err) {
				fail(`${where}.pattern is not a valid regex: ${(err as Error).message}`);
			}
			return;
		}
		case "text-min-length": {
			if (typeof m.field !== "string") fail(`${where}.field must be a string`);
			if (typeof m.min !== "number") fail(`${where}.min must be a number`);
			return;
		}
		case "field-equals": {
			if (typeof m.field !== "string") fail(`${where}.field must be a string`);
			return;
		}
		case "field-missing":
		case "field-present": {
			if (typeof m.field !== "string") fail(`${where}.field must be a string`);
			return;
		}
		case "unbounded-path-param": {
			const hasNames = Array.isArray(m.names) && m.names.length > 0;
			const hasPattern = typeof m.namePattern === "string" && m.namePattern.length > 0;
			if (!hasNames && !hasPattern) {
				fail(`${where} needs at least one of names or namePattern`);
			}
			if (hasPattern) {
				try {
					new RegExp(m.namePattern as string);
				} catch (err) {
					fail(`${where}.namePattern is not a valid regex: ${(err as Error).message}`);
				}
			}
			return;
		}
		case "base64-blob": {
			if (m.minLength !== undefined && typeof m.minLength !== "number") {
				fail(`${where}.minLength must be a number`);
			}
			if (m.requireDecodable !== undefined && typeof m.requireDecodable !== "boolean") {
				fail(`${where}.requireDecodable must be a boolean`);
			}
			return;
		}
		case "co-occurring-params": {
			if (!Array.isArray(m.groups) || m.groups.length < 2) {
				fail(`${where}.groups must contain at least two groups`);
			}
			return;
		}
		default:
			fail(`${where} is unreachable`);
	}
}

function validateRule(rule: unknown, index: number): asserts rule is Rule {
	const where = `rules[${index}]`;
	if (typeof rule !== "object" || rule === null) fail(`${where} is not an object`);
	const r = rule as Record<string, unknown>;
	if (typeof r.id !== "string" || r.id.length === 0) fail(`${where}.id must be a string`);
	if (typeof r.name !== "string") fail(`${where}.name must be a string`);
	if (!SEVERITIES.includes(r.severity as Severity)) {
		fail(`${where}.severity must be one of ${SEVERITIES.join(", ")}`);
	}
	if (typeof r.title !== "string") fail(`${where}.title must be a string`);
	if (typeof r.detail !== "string") fail(`${where}.detail must be a string`);
	if (typeof r.remediation !== "string") fail(`${where}.remediation must be a string`);
	if (!Array.isArray(r.subjects) || r.subjects.length === 0) {
		fail(`${where}.subjects must be a non-empty array`);
	}
	for (const s of r.subjects) {
		if (!SUBJECT_KINDS.has(s as string)) fail(`${where}.subjects has unknown kind ${JSON.stringify(s)}`);
	}
	validateMatcher(r.match, `${where}.match`);
}

/** Validate and compile a rule set. */
export function loadRuleSet(raw: unknown): LoadedRule[] {
	if (typeof raw !== "object" || raw === null) fail("rule set is not an object");
	const set = raw as Partial<RuleSet>;
	if (!Array.isArray(set.rules)) fail("rule set has no rules array");

	const seen = new Set<string>();
	set.rules.forEach((rule, i) => {
		validateRule(rule, i);
		if (seen.has(rule.id)) fail(`duplicate rule id ${rule.id}`);
		seen.add(rule.id);
	});

	return set.rules.map((rule) => ({ ...rule, compiled: new Map() }));
}

/** Load every `*.json` rule file in a directory. */
export function loadRuleDirectory(dir: string): LoadedRule[] {
	const files = readdirSync(dir)
		.filter((f) => f.endsWith(".json"))
		.sort();
	const rules: LoadedRule[] = [];
	for (const file of files) {
		const raw = JSON.parse(readFileSync(join(dir, file), "utf8")) as unknown;
		rules.push(...loadRuleSet(raw));
	}
	return rules;
}
