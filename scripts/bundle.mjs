#!/usr/bin/env node
/**
 * Bundle the CLI into one file.
 *
 * A published scanner should be one installable thing with one obvious
 * entry point, not a workspace with a dependency on a sibling package that
 * also has to be published first. The MCP SDK stays external: it is a real
 * dependency, it is large, and its version is worth pinning.
 */

import { build } from "esbuild";
import { chmodSync, cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

// The rules ship beside the binary, so a published install can still read
// them, and a user can point --rules at a copy to extend them.
const rulesSrc = resolve(root, "packages", "core", "rules");
const rulesDest = resolve(root, "packages", "cli", "rules");
rmSync(rulesDest, { recursive: true, force: true });
mkdirSync(rulesDest, { recursive: true });
cpSync(rulesSrc, rulesDest, { recursive: true });

const result = await build({
	entryPoints: [resolve(root, "packages", "cli", "src", "cli.ts")],
	outfile: resolve(root, "packages", "cli", "dist", "cli.js"),
	bundle: true,
	platform: "node",
	format: "esm",
	target: "node22",
	sourcemap: false,
	// The SDK is a real dependency and stays external.
	external: ["@modelcontextprotocol/sdk", "@modelcontextprotocol/sdk/*"],
	banner: {
		js: "#!/usr/bin/env node",
	},
	logLevel: "info",
});

if (result.errors.length > 0) {
	process.exit(1);
}

chmodSync(resolve(root, "packages", "cli", "dist", "cli.js"), 0o755);
