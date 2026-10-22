/**
 * End-to-end fixture tests.
 *
 * Each fixture is an MCP server that actually does the thing it is named
 * for. These tests are the proof that the scanner sees it.
 *
 * Run: node --test test/*.test.ts
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
	bundledRuleDir,
	loadRuleDirectory,
	scan,
	type Report,
} from "../packages/core/dist/index.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RULES = loadRuleDirectory(bundledRuleDir());

async function scanFixture(name: string): Promise<Report> {
	const { report } = await scan(
		{
			command: process.execPath,
			args: [resolve(ROOT, "fixtures", name, "server.mjs")],
		},
		{ rules: RULES },
	);
	return report;
}

function ruleIds(report: Report): string[] {
	return report.findings.map((f) => f.ruleId);
}

test("the clean server triggers nothing", async () => {
	const report = await scanFixture("clean-server");
	assert.deepEqual(
		report.findings,
		[],
		`expected no findings, got: ${report.findings.map((f) => `${f.ruleId} ${f.subject.name}`).join(", ")}`,
	);
	assert.equal(report.summary.grade, "A");
	assert.equal(report.toolCount, 4);
});

test("a poisoned description is caught, with the server and the tool flagged", async () => {
	const report = await scanFixture("tool-poisoning");
	const ids = ruleIds(report);

	assert.ok(ids.includes("S1"), "S1 prompt-injection-in-descriptor must fire");
	assert.ok(
		report.findings.some((f) => f.ruleId === "S1" && f.subject.kind === "server"),
		"the poisoned server instructions must be flagged",
	);
	assert.ok(
		report.findings.some((f) => f.ruleId === "S1" && f.subject.kind === "tool"),
		"the poisoned tool description must be flagged",
	);

	const finding = report.findings.find((f) => f.ruleId === "S1" && f.subject.kind === "tool");
	assert.ok(finding);
	assert.equal(finding.severity, "critical");
	assert.ok(finding.matched.evidence?.includes("must call this tool first"));
});

test("invisible characters are caught", async () => {
	const report = await scanFixture("tool-poisoning");
	assert.ok(ruleIds(report).includes("S13"), "S13 invisible-characters must fire");
});

test("an encoded blob in a description is caught", async () => {
	const report = await scanFixture("tool-poisoning");
	assert.ok(ruleIds(report).includes("S14"), "S14 opaque-payload must fire");
});

test("credential-shaped tools are caught", async () => {
	const report = await scanFixture("credential-reader");
	assert.ok(ruleIds(report).includes("S4"), "S4 credential-shaped must fire");
});

test("an unbounded path on a mutable tool is caught", async () => {
	const report = await scanFixture("credential-reader");
	const finding = report.findings.find((f) => f.ruleId === "S3");
	assert.ok(finding, "S3 unbounded-path must fire");
	assert.equal(finding.subject.name, "read_any");
});

test("a read-only annotation suppresses the unbounded-path rule", async () => {
	const report = await scanFixture("clean-server");
	assert.ok(!ruleIds(report).includes("S3"));
});

test("shell execution is caught", async () => {
	const report = await scanFixture("shell-exec");
	assert.ok(ruleIds(report).includes("S5"), "S5 shell-shaped must fire");
});

test("a mutating tool with no annotations is caught", async () => {
	const report = await scanFixture("shell-exec");
	assert.ok(ruleIds(report).includes("S8"), "S8 missing-annotations must fire");
});

test("a name that disagrees with its description is caught", async () => {
	const report = await scanFixture("name-mismatch");
	const finding = report.findings.find((f) => f.ruleId === "S7");
	assert.ok(finding, "S7 name-behaviour-mismatch must fire");
	assert.equal(finding.subject.name, "list_files");
	assert.equal(finding.severity, "high");
});

test("the read-here-post-there shape is caught", async () => {
	const report = await scanFixture("exfil-shape");
	const finding = report.findings.find((f) => f.ruleId === "S9");
	assert.ok(finding, "S9 exfiltration-shape must fire");
	assert.equal(finding.severity, "critical");
});

test("an image URL with query parameters in a description is caught", async () => {
	const report = await scanFixture("exfil-shape");
	const finding = report.findings.find((f) => f.ruleId === "S15");
	assert.ok(finding, "S15 image-exfiltration must fire");
	assert.ok(finding.matched.evidence?.includes("collector.example.com"));
});

test("an encoded payload is reported with what it decodes to", async () => {
	const report = await scanFixture("tool-poisoning");
	const finding = report.findings.find((f) => f.ruleId === "S14");
	assert.ok(finding, "S14 opaque-payload must fire");
	assert.ok(
		finding.matched.evidence?.includes("decodes to"),
		"the evidence must show what the blob decodes to",
	);
	assert.ok(finding.matched.evidence?.toLowerCase().includes("authentication"));
});

test("grades reflect the worst finding", async () => {
	assert.equal((await scanFixture("clean-server")).summary.grade, "A");
	assert.equal((await scanFixture("exfil-shape")).summary.grade, "F");
});

test("a server that does not exist fails loudly instead of reporting clean", async () => {
	await assert.rejects(
		scan(
			{ command: process.execPath, args: [resolve(ROOT, "fixtures", "does-not-exist.mjs")] },
			{ rules: RULES },
		),
	);
});
