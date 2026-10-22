/**
 * Remote server tests.
 *
 * A remote MCP server is a different code path: a different transport, no
 * sandbox, and no probe phase. These tests prove that path works and that it
 * fails loudly rather than silently.
 *
 * Run: node --test test/*.test.ts
 */

import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { resolve } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import {
	bundledRuleDir,
	inferTransport,
	loadRuleDirectory,
	scan,
	type Report,
} from "../packages/core/dist/index.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RULES = loadRuleDirectory(bundledRuleDir());
const PORT = 18099;

let server: ChildProcess | undefined;

before(async () => {
	server = spawn(process.execPath, [resolve(ROOT, "fixtures", "http-server", "server.mjs")], {
		env: { ...process.env, PORT: String(PORT) },
		stdio: ["ignore", "pipe", "pipe"],
	});

	await new Promise<void>((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error("the http fixture did not start")), 15_000);
		server?.stdout?.on("data", (chunk: Buffer) => {
			if (chunk.toString().includes("listening")) {
				clearTimeout(timer);
				resolve();
			}
		});
		server?.on("error", reject);
	});
});

after(() => {
	server?.kill();
});

async function scanRemote(url: string, probe = false): Promise<Report> {
	const { report } = await scan({ url }, { rules: RULES, probe });
	return report;
}

test("the transport is inferred from the URL", () => {
	assert.equal(inferTransport("https://example.com/mcp"), "http");
	assert.equal(inferTransport("https://example.com/streamable"), "http");
	assert.equal(inferTransport("https://example.com/sse"), "sse");
	assert.equal(inferTransport("https://example.com/"), "sse");
});

test("a remote server is scanned and its tools are found", async () => {
	const report = await scanRemote(`http://127.0.0.1:${PORT}/mcp`);
	assert.equal(report.server.name, "http-server");
	assert.equal(report.toolCount, 2);
});

test("the rules run against a remote server", async () => {
	const report = await scanRemote(`http://127.0.0.1:${PORT}/mcp`);
	const ids = report.findings.map((f) => f.ruleId);
	assert.ok(ids.includes("S1"), "the poisoned description of a remote tool must be caught");
});

test("the probe phase is refused for a remote server, with a reason", async () => {
	const report = await scanRemote(`http://127.0.0.1:${PORT}/mcp`, true);
	assert.equal(report.observations, undefined, "a remote server must not be probed");
	assert.ok(
		(report.probeNotes ?? []).some((n) => n.includes("only works for local")),
		"the report must say why the probe did not run",
	);
});

test("a remote server that is not there is an error, not a clean scan", async () => {
	await assert.rejects(scanRemote("http://127.0.0.1:1/mcp"));
});
