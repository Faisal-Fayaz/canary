/**
 * Rule schema.
 *
 * Rules are DATA, not code. A rule file can be extended by a user without
 * recompiling Canary, and the shipped rules can be updated without a release.
 *
 * The matcher vocabulary is intentionally small and orthogonal: a rule is a
 * tree of matchers over named fields of a subject.
 */

import type { Severity, SubjectKind } from "./types.js";

export type Matcher =
	| { type: "all"; of: Matcher[] }
	| { type: "any"; of: Matcher[] }
	| { type: "not"; of: Matcher }
	| { type: "text-regex"; field: string; pattern: string; flags?: string }
	| { type: "text-regex-multi"; fields: string[]; pattern: string; flags?: string }
	| { type: "text-min-length"; field: string; min: number }
	| { type: "list-regex"; field: string; pattern: string; flags?: string }
	| { type: "field-equals"; field: string; value: unknown }
	| { type: "field-missing"; field: string }
	| { type: "field-present"; field: string }
	| { type: "unbounded-path-param"; names?: string[]; namePattern?: string }
	| { type: "base64-blob"; field?: string; minLength?: number; requireDecodable?: boolean }
	| { type: "co-occurring-params"; groups: string[][] };

export interface Rule {
	/** Stable short id, e.g. `S1`. */
	id: string;
	name: string;
	severity: Severity;
	title: string;
	/** Why this matters. Shown in the report and in `canary explain`. */
	detail: string;
	/** What to do about it. */
	remediation: string;
	/** Which subject kinds this rule is evaluated against. */
	subjects: SubjectKind[];
	match: Matcher;
}

export interface RuleSet {
	version: number;
	rules: Rule[];
}

/** Runtime shape of a single rule after validation. */
export interface LoadedRule extends Rule {
	/** Compiled regexes, keyed by the index path they came from. */
	compiled: Map<string, RegExp>;
}
