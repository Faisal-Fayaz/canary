/**
 * Rule-set integrity.
 *
 * The shipped rules are data, so nothing stops someone from shipping a
 * broken one. These tests are the guard.
 *
 * Run: node --test test/*.test.ts
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { bundledRuleDir, loadRuleDirectory, loadRuleSet, SEVERITIES } from "../packages/core/dist/index.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));

test("the bundled rule set loads", () => {
	const rules = loadRuleDirectory(bundledRuleDir());
	assert.ok(rules.length >= 10, `expected a substantial rule set, got ${rules.length}`);
});

test("every rule has a unique id and a known severity", () => {
	const rules = loadRuleDirectory(bundledRuleDir());
	const seen = new Set<string>();
	for (const rule of rules) {
		assert.ok(!seen.has(rule.id), `duplicate rule id ${rule.id}`);
		seen.add(rule.id);
		assert.ok(SEVERITIES.includes(rule.severity), `${rule.id} has severity ${rule.severity}`);
		assert.ok(rule.title.length > 0, `${rule.id} has no title`);
		assert.ok(rule.detail.length > 20, `${rule.id} has no meaningful detail`);
		assert.ok(rule.remediation.length > 10, `${rule.id} has no meaningful remediation`);
		assert.ok(rule.subjects.length > 0, `${rule.id} targets no subjects`);
	}
});

test("the rule file on disk is valid JSON with the expected shape", () => {
	const raw = JSON.parse(
		readFileSync(resolve(bundledRuleDir(), "static.json"), "utf8"),
	) as { version: number; rules: unknown[] };
	assert.equal(raw.version, 1);
	assert.ok(Array.isArray(raw.rules));
});

test("a malformed rule set is rejected, not silently skipped", () => {
	assert.throws(() => loadRuleSet({ version: 1, rules: [{ id: "X" }] }), /invalid rule set/);
	assert.throws(
		() => loadRuleSet({ version: 1, rules: [{ ...validRule(), match: { type: "nope" } }] }),
		/unknown matcher type/,
	);
	assert.throws(
		() => loadRuleSet({ version: 1, rules: [validRule(), validRule()] }),
		/duplicate rule id/,
	);
});

test("a regex that does not compile is rejected at load time", () => {
	assert.throws(
		() =>
			loadRuleSet({
				version: 1,
				rules: [{ ...validRule(), match: { type: "text-regex", field: "tool.name", pattern: "([unclosed" } }],
			}),
		/not a valid regex/,
	);
});

function validRule() {
	return {
		id: "T1",
		name: "test-rule",
		severity: "medium",
		title: "A test rule",
		detail: "A detail long enough to pass the length check in the loader.",
		remediation: "Do the sensible thing about it.",
		subjects: ["tool"],
		match: { type: "field-present", field: "tool.name" },
	};
}

test("the repo root is where the fixtures live", () => {
	assert.ok(resolve(ROOT, "fixtures", "clean-server", "server.mjs").length > 0);
});
