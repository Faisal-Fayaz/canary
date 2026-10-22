#!/usr/bin/env node
/**
 * Mark the built CLI as executable, so `npm link` and a global install give
 * a binary that can be run directly.
 */

import { chmodSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const target = resolve(here, "..", "packages", "cli", "dist", "cli.js");

try {
	chmodSync(target, 0o755);
} catch (err) {
	process.stderr.write(`could not chmod ${target}: ${err.message}\n`);
	process.exit(1);
}
