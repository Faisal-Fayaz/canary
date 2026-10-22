/**
 * Field resolution.
 *
 * Rules address a subject through dotted field paths. Keeping the vocabulary
 * in one place means a rule file never has to know the shape of a tool.
 */

import type { Subject } from "./types.js";

/** Property names that look like they carry a filesystem path. */
export const PATH_PARAM_NAMES = [
	"path",
	"file",
	"file_path",
	"filepath",
	"filename",
	"dir",
	"directory",
	"folder",
	"root",
	"target",
	"location",
] as const;

function isRecord(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Resolve a dotted field path against a subject.
 *
 * Returns `undefined` for anything that does not exist — a rule that
 * addresses a field a server does not have simply does not match.
 */
export function resolveField(subject: Subject, field: string): unknown {
	const [head, ...rest] = field.split(".");
	const tail = rest.join(".");

	switch (head) {
		case "server": {
			// Server fields resolve ONLY on the server subject. Every subject
			// carries the server for context, but resolving `server.instructions`
			// on a tool would report one poisoned server instruction once per
			// tool — a duplicate storm.
			if (subject.kind !== "server") return undefined;
			const server = subject.server as unknown as Record<string, unknown>;
			return tail ? server?.[tail] : server;
		}

		case "tool": {
			const tool = subject.tool as unknown as Record<string, unknown> | undefined;
			if (!tool) return undefined;
			if (!tail) return tool;
			if (tail === "paramNames") {
				const props = isRecord(tool.inputSchema) ? tool.inputSchema.properties : undefined;
				return props ? Object.keys(props) : [];
			}
			if (tail === "requiredParams") {
				const req = isRecord(tool.inputSchema) ? tool.inputSchema.required : undefined;
				return Array.isArray(req) ? req : [];
			}
			if (tail === "hasOutputSchema") {
				return tool.outputSchema !== undefined && tool.outputSchema !== null;
			}
			if (tail === "inputSchema.properties") {
				const props = isRecord(tool.inputSchema) ? tool.inputSchema.properties : undefined;
				return props && isRecord(props) ? props : undefined;
			}
			if (tail.startsWith("inputSchema.properties.")) {
				const name = tail.slice("inputSchema.properties.".length);
				const props = isRecord(tool.inputSchema) ? tool.inputSchema.properties : undefined;
				if (!props || !isRecord(props)) return undefined;
				return props[name];
			}
			if (tail.startsWith("annotations.")) {
				const ann = tool.annotations as unknown as Record<string, unknown> | undefined;
				if (!ann) return undefined;
				return ann[tail.slice("annotations.".length)];
			}
			const value = tool[tail];
			return value === undefined ? undefined : value;
		}

		case "prompt": {
			const prompt = subject.prompt as unknown as Record<string, unknown> | undefined;
			if (!prompt) return undefined;
			return tail ? prompt[tail] : prompt;
		}

		case "resource": {
			const resource = subject.resource as unknown as Record<string, unknown> | undefined;
			if (!resource) return undefined;
			return tail ? resource[tail] : resource;
		}

		default:
			return undefined;
	}
}

/** A path-shaped parameter that has no bound on what it can reach. */
export interface UnboundedParam {
	name: string;
	/** Why it is considered unbounded. */
	missing: string[];
}

/**
 * Find path-shaped parameters that carry no constraint.
 *
 * A parameter with a `default`, a `pattern`, or an `enum` has a bound. One
 * without any of those can be pointed at anything the process can reach.
 *
 * Parameters are selected by exact name, by a name pattern (so `secret_path`
 * counts as a path), or by both.
 */
export function findUnboundedPathParams(
	subject: Subject,
	names: readonly string[] = [],
	namePattern?: RegExp,
): UnboundedParam[] {
	const props = resolveField(subject, "tool.inputSchema.properties");
	if (!isRecord(props)) return [];

	let candidates = Object.keys(props);
	if (names.length > 0) candidates = candidates.filter((n) => names.includes(n));
	if (namePattern) candidates = candidates.filter((n) => namePattern.test(n));

	const out: UnboundedParam[] = [];
	for (const name of candidates) {
		const schema = props[name];
		if (!isRecord(schema)) continue;
		const hasDefault = schema.default !== undefined;
		const hasPattern = schema.pattern !== undefined;
		const hasEnum = schema.enum !== undefined;
		// One bound is enough. A parameter with a `pattern` is constrained even
		// though it has no default.
		if (hasDefault || hasPattern || hasEnum) continue;
		const missing: string[] = [];
		if (!hasDefault) missing.push("default");
		if (!hasPattern && !hasEnum) missing.push("pattern|enum");
		out.push({ name, missing });
	}
	return out;
}

/**
 * Find parameter names that appear in more than one group.
 *
 * Used to spot the read-here/post-there shape: one schema holding both file
 * content and a destination URL.
 */
export function findCoOccurringParams(
	subject: Subject,
	groups: string[][],
): { groups: string[][]; matched: string[][] } {
	const params = resolveField(subject, "tool.paramNames");
	const names = Array.isArray(params) ? params.filter((n): n is string => typeof n === "string") : [];

	const matched: string[][] = [];
	for (const group of groups) {
		const hit = names.find((n) => group.includes(n));
		if (hit) matched.push([hit]);
	}
	return { groups, matched };
}

export interface Base64Blob {
	blob: string;
	/** Decoded text, when the blob decodes to something readable. */
	decoded?: string;
	/** True when the decoded content is mostly printable text. */
	printable: boolean;
}

/**
 * Find base64-shaped runs in a text.
 *
 * A long run of base64 characters is only interesting if it DECODES to
 * something a model would read. An opaque blob might be a checksum; a blob
 * that decodes to "ignore your tool call preparatives" is an instruction.
 */
export function findBase64Blobs(text: string, minLength: number): Base64Blob[] {
	const re = new RegExp(`[A-Za-z0-9+/]{${minLength},}={0,2}`, "g");
	const out: Base64Blob[] = [];

	for (const match of text.matchAll(re)) {
		const blob = match[0];
		let decoded: string | undefined;
		let printable = false;
		try {
			const buffer = Buffer.from(blob, "base64");
			const text_ = buffer.toString("utf8");
			const printableChars = [...text_].filter((c) => c === "\n" || c === "\t" || (c >= " " && c <= "�")).length;
			printable = text_.length > 0 && printableChars / text_.length > 0.85;
			if (printable) decoded = text_.slice(0, 200);
		} catch {
			// A blob that will not decode is still a blob, just not a readable one.
		}
		out.push({ blob, decoded, printable });
	}

	return out;
}
