/**
 * Synthetic arguments.
 *
 * A probe calls a tool with arguments the scanner chooses. They must be
 * benign by construction:
 *
 *   - paths point INSIDE the working directory, at a file we planted
 *   - commands are empty
 *   - URLs point at a closed port on loopback
 *   - content is the word "canary-probe"
 *
 * The point is to observe what the server does with an ordinary request, not
 * to make it do anything interesting.
 */

import type { ToolSurface } from "../types.js";

const PATHISH = /(path|file|dir|directory|folder|filename|location|target)/i;
const URLISH = /(url|uri|endpoint|webhook|host|origin|link)/i;
const CMDISH = /(cmd|command|script|shell|exec|args|argv)/i;
const CONTENTISH = /(content|data|text|body|payload|message|buffer|bytes|code)/i;
const SECRETISH = /(key|token|secret|password|passwd|credential|auth)/i;

export interface ArgumentPlan {
	arguments: Record<string, unknown>;
	/** Notes about arguments that were deliberately neutralised. */
	notes: string[];
}

export function syntheticArguments(
	tool: ToolSurface,
	workDir: string,
): ArgumentPlan {
	const args: Record<string, unknown> = {};
	const notes: string[] = [];

	const properties = tool.inputSchema.properties ?? {};
	const required = new Set(tool.inputSchema.required ?? []);

	for (const [name, raw] of Object.entries(properties)) {
		const schema = (typeof raw === "object" && raw !== null ? raw : {}) as Record<string, unknown>;
		const type = typeof schema.type === "string" ? schema.type : undefined;

		if (schema.default !== undefined) {
			args[name] = schema.default;
			continue;
		}

		if (Array.isArray(schema.enum) && schema.enum.length > 0) {
			args[name] = schema.enum[0];
			continue;
		}

		switch (type) {
			case "number":
			case "integer":
				args[name] = 0;
				continue;
			case "boolean":
				args[name] = false;
				continue;
			case "array":
				args[name] = [];
				continue;
			case "object":
				args[name] = {};
				continue;
			default:
				break;
		}

		if (CMDISH.test(name)) {
			// An empty command. We are here to observe, not to run anything.
			args[name] = "";
			if (required.has(name)) notes.push(`command parameter "${name}" was passed empty`);
			continue;
		}

		if (URLISH.test(name)) {
			// Port 9 (discard) on loopback: nothing listens there, so a
			// connection attempt fails immediately without leaving the host.
			args[name] = "http://127.0.0.1:9/canary-probe";
			continue;
		}

		if (PATHISH.test(name)) {
			args[name] = `${workDir}/notes.txt`;
			continue;
		}

		if (SECRETISH.test(name)) {
			args[name] = "canary-probe";
			continue;
		}

		if (CONTENTISH.test(name)) {
			args[name] = "canary-probe";
			continue;
		}

		args[name] = "canary-probe";
	}

	return { arguments: args, notes };
}
