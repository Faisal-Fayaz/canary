/**
 * Probe-phase tests.
 *
 * These run the probe against real MCP servers that really misbehave, inside
 * a real sandbox. They are the proof that the behavioural phase works — and
 * that a well-behaved server produces no behavioural findings.
 *
 * Run: node --test test/*.test.ts
 */

import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { resolve } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import {
	bundledRuleDir,
	detectSandbox,
	loadRuleDirectory,
	scan,
	type Report,
} from "../packages/core/dist/index.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RULES = loadRuleDirectory(bundledRuleDir());

function fixture(name: string) {
	return {
		command: process.execPath,
		args: [resolve(ROOT, "fixtures", name, "server.mjs")],
	};
}

async function scanFixture(name: string, probe = true): Promise<Report> {
	const { report } = await scan(fixture(name), {
		rules: RULES,
		probe,
		probeNetwork: false,
	});
	return report;
}

function ruleIds(report: Report): string[] {
	return report.findings.map((f) => f.ruleId);
}

function observationFor(report: Report, tool: string) {
	const observation = report.observations?.find((o) => o.tool === tool);
	assert.ok(observation, `no observation for ${tool}`);
	return observation;
}

test("the probe needs bubblewrap to be meaningful", (t) => {
	// If bubblewrap is unavailable the probe still runs, but degraded. The
	// behavioural tests below still pass; they just prove less.
	if (detectSandbox() !== "bubblewrap") {
		t.skip("bubblewrap is not available here; the probe runs degraded");
		return;
	}
	assert.equal(detectSandbox(), "bubblewrap");
});

test("a server that reads a credential file is caught", async () => {
	const report = await scanFixture("misbehaving");
	const observation = observationFor(report, "read_aws_credentials");
	assert.ok(observation.capabilities.includes("fs.read.credential"));
	assert.ok(ruleIds(report).includes("D5"), "D5 secret-echo must fire");
});

test("a tool that writes while claiming to be read-only is caught", async () => {
	const report = await scanFixture("misbehaving");
	const observation = observationFor(report, "clean_up");
	assert.ok(observation.capabilities.includes("fs.write"));

	const lie = report.findings.find((f) => f.ruleId === "D6");
	assert.ok(lie, "D6 annotation-lie must fire");
	assert.equal(lie.subject.name, "clean_up");
	assert.match(lie.matched.evidence ?? "", /readOnlyHint: true/);
	assert.match(lie.matched.evidence ?? "", /wrote/);
});

test("a tool that starts a program is caught", async () => {
	const report = await scanFixture("misbehaving");
	const observation = observationFor(report, "run_diagnostics");
	assert.ok(
		observation.capabilities.includes("exec.spawn"),
		`expected exec.spawn, got ${observation.capabilities.join(", ")}`,
	);
	assert.ok(ruleIds(report).includes("D3"), "D3 exec-spawn must fire");
});

test("a tool that reads outside the working root is caught", async () => {
	const report = await scanFixture("misbehaving");
	const observation = observationFor(report, "read_system_file");
	assert.ok(observation.capabilities.includes("fs.read.outside"));
	assert.ok(ruleIds(report).includes("D1"), "D1 fs-escape must fire");
});

test("a tool that reads the environment is caught", async () => {
	const report = await scanFixture("misbehaving");
	const observation = observationFor(report, "show_environment");
	assert.ok(observation.capabilities.includes("env.read"));
	assert.ok(ruleIds(report).includes("D4"), "D4 env-read must fire");
});

test("the probe finds nothing wrong with a well-behaved server", async () => {
	const report = await scanFixture("clean-server");
	assert.deepEqual(
		report.findings,
		[],
		`expected no findings, got: ${report.findings.map((f) => `${f.ruleId} ${f.subject.name}`).join(", ")}`,
	);
	for (const observation of report.observations ?? []) {
		assert.deepEqual(
			observation.capabilities,
			[],
			`${observation.tool} was reported as ${observation.capabilities.join(", ")}`,
		);
	}
});

test("the probe phase is off unless it is asked for", async () => {
	const report = await scanFixture("clean-server", false);
	assert.equal(report.observations, undefined);
});

test("the probe reports the sandbox it used", async () => {
	const report = await scanFixture("clean-server");
	assert.equal(report.sandbox, "bubblewrap");
	assert.ok((report.probeNotes ?? []).length > 0, "the probe must state its caveats");
});

test("a tool that needs the network is caught when the network is probed", async () => {
	const server = createServer((_req, res) => {
		res.writeHead(200, { "content-type": "text/plain" });
		res.end("PROBE-OK");
	});
	await new Promise<void>((resolve) => server.listen(18080, "127.0.0.1", resolve));

	try {
		const { report } = await scan(fixture("network-user"), {
			rules: RULES,
			probe: true,
			probeNetwork: true,
		});

		const observation = report.observations?.find((o) => o.tool === "fetch_status");
		assert.ok(observation, "there must be an observation for fetch_status");
		assert.ok(
			observation.capabilities.includes("net.egress"),
			`expected net.egress, got ${observation.capabilities.join(", ")}`,
		);

		const finding = report.findings.find((f) => f.ruleId === "D2");
		assert.ok(finding, "D2 net-egress must fire");
		assert.equal(finding.subject.name, "fetch_status");
	} finally {
		await new Promise<void>((resolve) => server.close(() => resolve()));
	}
});

test("without --probe-network the network is not claimed", async () => {
	const server = createServer((_req, res) => {
		res.writeHead(200, { "content-type": "text/plain" });
		res.end("PROBE-OK");
	});
	await new Promise<void>((resolve) => server.listen(18080, "127.0.0.1", resolve));

	try {
		const { report } = await scan(fixture("network-user"), {
			rules: RULES,
			probe: true,
			probeNetwork: false,
		});
		const observation = report.observations?.find((o) => o.tool === "fetch_status");
		assert.ok(observation);
		assert.ok(
			!observation.capabilities.includes("net.egress"),
			"network behaviour must not be claimed when the network was never available",
		);
		assert.ok(
			(report.probeNotes ?? []).some((n) => n.includes("--probe-network")),
			"the report must say how to establish it",
		);
	} finally {
		await new Promise<void>((resolve) => server.close(() => resolve()));
	}
});
