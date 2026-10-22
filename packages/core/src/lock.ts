/**
 * Surface hashing — the "lockfile" half of Canary.
 *
 * Two hashes are produced, because they answer different questions:
 *
 *   surfaceHash  — names, schemas, annotations. Changes when the server
 *                  gains, loses, or reshapes a tool.
 *   contentHash  — the above plus descriptions and server instructions.
 *                  Changes when the server rewrites its prose, which is how a
 *                  prompt injection gets swapped in after an audit.
 *
 * The content hash exists because a server that keeps its tool surface but
 * edits its descriptions is the cheapest possible way to smuggle a new
 * instruction past a reviewer.
 */

import { createHash } from "node:crypto";

import type { Surface } from "./types.js";

/** Deterministic JSON: object keys sorted, arrays kept in order. */
export function canonicalJson(value: unknown): string {
	if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
	if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
	const entries = Object.entries(value as Record<string, unknown>)
		.filter(([, v]) => v !== undefined)
		.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
	return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export function sha256(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Structural view of the surface: what the server can DO. */
export function structuralView(surface: Surface): unknown {
	return {
		server: {
			name: surface.server.name,
			version: surface.server.version,
		},
		tools: surface.tools
			.map((t) => ({
				name: t.name,
				inputSchema: t.inputSchema,
				outputSchema: t.outputSchema,
				annotations: t.annotations,
			}))
			.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
		resources: surface.resources
			.map((r) => ({ name: r.name, uri: r.uri, mimeType: r.mimeType }))
			.sort((a, b) => ((a.name ?? "") < (b.name ?? "") ? -1 : 1)),
	};
}

/** Full view: adds everything a human reads. */
export function contentView(surface: Surface): unknown {
	const base = structuralView(surface) as Record<string, unknown>;
	return {
		...base,
		server: { ...(base.server as Record<string, unknown>), instructions: surface.server.instructions },
		tools: surface.tools
			.map((t) => ({
				name: t.name,
				description: t.description,
				inputSchema: t.inputSchema,
				outputSchema: t.outputSchema,
				annotations: t.annotations,
			}))
			.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
		prompts: surface.prompts
			.map((p) => ({ name: p.name, description: p.description, text: p.text }))
			.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
	};
}

export interface Hashes {
	surfaceHash: string;
	contentHash: string;
}

export function hashSurface(surface: Surface): Hashes {
	return {
		surfaceHash: sha256(canonicalJson(structuralView(surface))),
		contentHash: sha256(canonicalJson(contentView(surface))),
	};
}

export interface LockFile {
	tool: "canary";
	version: number;
	generatedAt: string;
	server: { name?: string; version?: string };
	toolCount: number;
	surfaceHash: string;
	contentHash: string;
}

export function buildLock(surface: Surface, hashes: Hashes, generatedAt: string): LockFile {
	return {
		tool: "canary",
		version: 1,
		generatedAt,
		server: { name: surface.server.name, version: surface.server.version },
		toolCount: surface.tools.length,
		surfaceHash: hashes.surfaceHash,
		contentHash: hashes.contentHash,
	};
}
