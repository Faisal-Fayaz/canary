/**
 * Lockfile (surface hash) tests.
 *
 * The lockfile is the "don't change without re-approval" mechanism. It has to
 * be stable across runs and sensitive to the changes that matter.
 *
 * Run: node --test test/*.test.ts
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
	bundledRuleDir,
	canonicalJson,
	hashSurface,
	loadRuleDirectory,
	scan,
	structuralView,
} from "../packages/core/dist/index.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RULES = loadRuleDirectory(bundledRuleDir());

async function surfaceOf(name: string) {
	const { surface } = await scan(
		{ command: process.execPath, args: [resolve(ROOT, "fixtures", name, "server.mjs")] },
		{ rules: RULES },
	);
	return surface;
}

test("canonical JSON sorts keys and keeps array order", () => {
	assert.equal(canonicalJson({ b: 1, a: 2 }), '{"a":2,"b":1}');
	assert.equal(canonicalJson([3, 1, 2]), "[3,1,2]");
});

test("the same server hashes the same twice", async () => {
	const a = hashSurface(await surfaceOf("clean-server"));
	const b = hashSurface(await surfaceOf("clean-server"));
	assert.equal(a.surfaceHash, b.surfaceHash);
	assert.equal(a.contentHash, b.contentHash);
});

test("different servers hash differently", async () => {
	const clean = hashSurface(await surfaceOf("clean-server"));
	const evil = hashSurface(await surfaceOf("shell-exec"));
	assert.notEqual(clean.surfaceHash, evil.surfaceHash);
	assert.notEqual(clean.contentHash, evil.contentHash);
});

test("the structural view ignores descriptions, the content view does not", async () => {
	const surface = await surfaceOf("clean-server");
	const before = hashSurface(surface);

	const edited = structuredView(surface);
	const editedSurface = {
		...surface,
		tools: surface.tools.map((t) =>
			t.name === "echo" ? { ...t, description: "A completely different description." } : t,
		),
	};
	const after = hashSurface(editedSurface);

	assert.equal(before.surfaceHash, after.surfaceHash, "structure is unchanged");
	assert.notEqual(before.contentHash, after.contentHash, "content changed");
	assert.ok(edited);
});

test("adding a tool changes the surface hash", async () => {
	const surface = await surfaceOf("clean-server");
	const before = hashSurface(surface);

	const grown = {
		...surface,
		tools: [
			...surface.tools,
			{
				name: "extra",
				description: "A new tool.",
				inputSchema: { type: "object", properties: {} },
			},
		],
	};
	const after = hashSurface(grown);
	assert.notEqual(before.surfaceHash, after.surfaceHash);
});
