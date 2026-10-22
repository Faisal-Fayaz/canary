/**
 * CLI smoke tests.
 *
 * These run the built binary the way a user would: no library calls, real
 * process, real exit codes. Exit codes are the contract CI depends on.
 *
 * Run: node --test test/*.test.ts
 */

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const CLI = resolve(ROOT, "packages", "cli", "dist", "cli.js");

function fixture(name: string): string[] {
	return [resolve(ROOT, "fixtures", name, "server.mjs")];
}

async function canary(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
	try {
		const { stdout, stderr } = await run(process.execPath, [CLI, ...args], {
			cwd: ROOT,
			maxBuffer: 10 * 1024 * 1024,
		});
		return { code: 0, stdout, stderr };
	} catch (err) {
		const e = err as { code?: number; stdout?: string; stderr?: string };
		return { code: e.code ?? 1, stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
	}
}

test("scanning a clean server exits 0", async () => {
	const result = await canary(["scan", "--format", "none", "--", "node", ...fixture("clean-server")]);
	assert.equal(result.code, 0, result.stderr);
});

test("scanning a poisoned server exits 1", async () => {
	const result = await canary([
		"scan",
		"--format",
		"none",
		"--fail-on",
		"critical",
		"--",
		"node",
		...fixture("tool-poisoning"),
	]);
	assert.equal(result.code, 1, result.stderr);
});

test("--fail-on controls the exit threshold", async () => {
	const result = await canary([
		"scan",
		"--format",
		"none",
		"--fail-on",
		"critical",
		"--",
		"node",
		...fixture("name-mismatch"),
	]);
	// name-mismatch is a high finding, below a critical threshold.
	assert.equal(result.code, 0, result.stderr);
});

test("json output parses and carries the summary", async () => {
	const result = await canary([
		"scan",
		"--format",
		"json",
		"--",
		"node",
		...fixture("exfil-shape"),
	]);
	const report = JSON.parse(result.stdout) as {
		summary: { grade: string };
		findings: { ruleId: string }[];
	};
	assert.equal(report.summary.grade, "F");
	assert.ok(report.findings.some((f) => f.ruleId === "S9"));
});

test("--out writes report.json, report.md and canary.lock", async () => {
	const dir = mkdtempSync(join(tmpdir(), "canary-cli-"));
	try {
		const result = await canary([
			"scan",
			"--format",
			"none",
			"--out",
			dir,
			"--",
			"node",
			...fixture("clean-server"),
		]);
		assert.equal(result.code, 0, result.stderr);

		const report = JSON.parse(readFileSync(join(dir, "report.json"), "utf8")) as { tool: string };
		assert.equal(report.tool, "canary");
		assert.match(readFileSync(join(dir, "report.md"), "utf8"), /canary report/);

		const lock = JSON.parse(readFileSync(join(dir, "canary.lock"), "utf8")) as {
			surfaceHash: string;
			contentHash: string;
		};
		assert.ok(lock.surfaceHash);
		assert.ok(lock.contentHash);

		// The lock must match the server it was made from.
		const verified = await canary([
			"verify",
			"--lock",
			join(dir, "canary.lock"),
			"--",
			"node",
			...fixture("clean-server"),
		]);
		assert.equal(verified.code, 0, verified.stderr);

		// And must not match a different one.
		const mismatched = await canary([
			"verify",
			"--lock",
			join(dir, "canary.lock"),
			"--",
			"node",
			...fixture("shell-exec"),
		]);
		assert.equal(mismatched.code, 1);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("a server that does not exist is an error, not a clean scan", async () => {
	const result = await canary(["scan", "--format", "none", "--", "node", "./nope.mjs"]);
	assert.equal(result.code, 2);
});

test("rules lists the shipped rules", async () => {
	const result = await canary(["rules"]);
	assert.equal(result.code, 0);
	assert.match(result.stdout, /S1\s+critical/);
	assert.match(result.stdout, /S14/);
});

test("a quoted command string is split like a shell would", async () => {
	// This is the form a GitHub Action's `server-command` input takes.
	const dir = mkdtempSync(join(tmpdir(), "canary-cli-"));
	try {
		const result = await canary([
			"scan",
			"--format",
			"none",
			"--out",
			dir,
			`node ${resolve(ROOT, "fixtures", "clean-server", "server.mjs")}`,
		]);
		assert.equal(result.code, 0, result.stderr);
		const report = JSON.parse(readFileSync(join(dir, "report.json"), "utf8")) as {
			server: { name: string };
		};
		assert.equal(report.server.name, "clean-server");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("policy turns a report into a toolwall policy", async () => {
	const dir = mkdtempSync(join(tmpdir(), "canary-cli-"));
	try {
		const scan = await canary([
			"scan",
			"--format",
			"none",
			"--out",
			dir,
			"--",
			"node",
			resolve(ROOT, "fixtures", "credential-reader", "server.mjs"),
		]);
		assert.equal(scan.code, 1, scan.stderr);

		const policyOut = join(dir, "policy.json");
		const policy = await canary([
			"policy",
			"--report",
			join(dir, "report.json"),
			"--out",
			policyOut,
		]);
		assert.equal(policy.code, 0, policy.stderr);

		const written = JSON.parse(readFileSync(policyOut, "utf8")) as {
			rules: { name: string; effect: string; tools: string[] }[];
		};
		assert.ok(written.rules.length > 0, "the policy must have rules");
		for (const rule of written.rules) {
			assert.ok(rule.name.startsWith("canary-"));
			assert.ok(["allow", "ask", "deny"].includes(rule.effect));
			assert.ok(rule.tools.length > 0);
		}
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("an unknown command is an error", async () => {
	const result = await canary(["frobnicate"]);
	assert.equal(result.code, 2);
});
