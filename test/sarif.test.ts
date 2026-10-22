/**
 * SARIF reporter tests.
 *
 * SARIF is how findings reach a pull request. If it is malformed, GitHub
 * silently drops the results and the tool looks like it found nothing.
 *
 * Run: node --test test/*.test.ts
 */

import assert from "node:assert/strict";
import { resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
	bundledRuleDir,
	loadRuleDirectory,
	scan,
	toSarif,
} from "../packages/core/dist/index.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RULES = loadRuleDirectory(bundledRuleDir());

test("SARIF output has the shape code scanning expects", async () => {
	const { report } = await scan(
		{
			command: process.execPath,
			args: [resolve(ROOT, "fixtures", "exfil-shape", "server.mjs")],
		},
		{ rules: RULES },
	);

	const sarif = toSarif(report) as {
		version: string;
		runs: {
			tool: { driver: { name: string; rules: { id: string }[] } };
			results: { ruleId: string; level: string }[];
		}[];
	};

	assert.equal(sarif.version, "2.1.0");
	assert.equal(sarif.runs.length, 1);
	assert.equal(sarif.runs[0]?.tool.driver.name, "canary");
	assert.ok(sarif.runs[0]?.tool.driver.rules.length > 0, "rules must be declared");
	assert.ok(sarif.runs[0]?.results.length > 0, "results must be present");

	// Every result must reference a declared rule.
	const declared = new Set(sarif.runs[0]?.tool.driver.rules.map((r) => r.id));
	for (const result of sarif.runs[0]?.results ?? []) {
		assert.ok(declared.has(result.ruleId), `result ${result.ruleId} has no declared rule`);
		assert.ok(["note", "warning", "error"].includes(result.level));
	}
});

test("a clean scan produces valid but empty SARIF", async () => {
	const { report } = await scan(
		{
			command: process.execPath,
			args: [resolve(ROOT, "fixtures", "clean-server", "server.mjs")],
		},
		{ rules: RULES },
	);

	const sarif = toSarif(report) as { runs: { results: unknown[] }[] };
	assert.deepEqual(sarif.runs[0]?.results, []);
});
