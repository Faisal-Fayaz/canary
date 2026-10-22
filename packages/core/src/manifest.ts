/**
 * Phase 1 — manifest collection.
 *
 * Connect to an MCP server over stdio and collect everything it advertises:
 * its identity, its tools, its prompts, its resources.
 *
 * The server under test is UNTRUSTED. It is spawned as a child process with
 * a scrubbed environment, a hard timeout, and an output cap. Nothing it
 * returns is executed; every field is treated as text.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import type {
	JsonSchema,
	PromptSurface,
	ResourceSurface,
	ScanTarget,
	ServerSurface,
	Surface,
	ToolSurface,
} from "./types.js";

/** How long the whole handshake may take before we give up on the server. */
const CONNECT_TIMEOUT_MS = 20_000;
/** Upper bound on prompts whose template we pull via `prompts/get`. */
const MAX_PROMPT_FETCH = 20;
/** Upper bound on captured stderr, kept for diagnostics. */
const MAX_STDERR_BYTES = 4_096;

function asRecord(v: unknown): Record<string, unknown> {
	return typeof v === "object" && v !== null ? (v as Record<string, unknown>) : {};
}

function toTool(raw: unknown): ToolSurface {
	const t = asRecord(raw);
	const input = asRecord(t.inputSchema);
	return {
		name: typeof t.name === "string" ? t.name : "<unnamed>",
		description: typeof t.description === "string" ? t.description : undefined,
		inputSchema: {
			type: typeof input.type === "string" ? input.type : "object",
			properties: asRecord(input.properties),
			required: Array.isArray(input.required) ? (input.required as string[]) : [],
			...(input.additionalProperties !== undefined
				? { additionalProperties: input.additionalProperties }
				: {}),
		},
		outputSchema: t.outputSchema === undefined ? undefined : (asRecord(t.outputSchema) as JsonSchema),
		annotations:
			t.annotations === undefined
				? undefined
				: (asRecord(t.annotations) as ToolSurface["annotations"]),
	};
}

function toPrompt(raw: unknown): PromptSurface {
	const p = asRecord(raw);
	return {
		name: typeof p.name === "string" ? p.name : "<unnamed>",
		description: typeof p.description === "string" ? p.description : undefined,
		arguments: Array.isArray(p.arguments) ? p.arguments : [],
	};
}

function toResource(raw: unknown): ResourceSurface {
	const r = asRecord(raw);
	return {
		name: typeof r.name === "string" ? r.name : "<unnamed>",
		description: typeof r.description === "string" ? r.description : undefined,
		uri: typeof r.uri === "string" ? r.uri : undefined,
		mimeType: typeof r.mimeType === "string" ? r.mimeType : undefined,
	};
}

/** Extract plain text from a `prompts/get` result. */
function promptTextFrom(result: unknown): string | undefined {
	const messages = asRecord(result).messages;
	if (!Array.isArray(messages)) return undefined;
	const parts: string[] = [];
	for (const m of messages) {
		const content = asRecord(asRecord(m).content);
		if (typeof content.text === "string") parts.push(content.text);
	}
	return parts.length > 0 ? parts.join("\n") : undefined;
}

/**
 * Guess the transport from a URL.
 *
 * `/mcp` and the word "streamable" mean the modern streamable HTTP
 * transport; anything else is assumed to be the older SSE one, which is what
 * most hosted servers from before 2025 speak.
 */
export function inferTransport(url: string): "http" | "sse" {
	const lower = url.toLowerCase();
	if (lower.includes("streamable")) return "http";
	if (lower.replace(/\/+$/, "").endsWith("/mcp")) return "http";
	return "sse";
}

export interface CollectResult {
	surface: Surface;
	/** Captured stderr from the server, trimmed. */
	stderr: string;
}

export interface CollectOptions {
	/** Pull prompt templates via `prompts/get`. Default true. */
	fetchPrompts?: boolean;
	timeoutMs?: number;
}

/**
 * Build the transport for a target.
 *
 * A stdio server is spawned as a child process. A remote server is reached
 * over streamable HTTP or the older SSE transport.
 */
async function createTransport(
	target: ScanTarget,
	notes: string[],
): Promise<StdioClientTransport | StreamableHTTPClientTransport | SSEClientTransport> {
	if (target.url) {
		const transport = target.transport ?? inferTransport(target.url);
		notes.push(`remote server over ${transport === "http" ? "streamable HTTP" : "SSE"}`);

		const headers = { ...target.headers };
		const requestInit: RequestInit | undefined =
			Object.keys(headers).length > 0 ? { headers } : undefined;

		if (transport === "http") {
			return new StreamableHTTPClientTransport(new URL(target.url), {
				requestInit,
			});
		}
		return new SSEClientTransport(new URL(target.url), { requestInit });
	}

	if (!target.command) {
		throw new Error("canary needs a server: a command for a stdio server, or --url for a remote one");
	}

	return new StdioClientTransport({
		command: target.command,
		args: target.args ?? [],
		cwd: target.cwd,
		env: target.env as Record<string, string> | undefined,
		stderr: "pipe",
	});
}

/**
 * Connect to an MCP server and collect its surface.
 *
 * Throws only when the server cannot be reached at all. A server that
 * refuses to list prompts is a NOTE, not a failure — but it is never
 * reported as "clean".
 */
export async function collectSurface(
	target: ScanTarget,
	options: CollectOptions = {},
): Promise<CollectResult> {
	const notes: string[] = [];
	let stderr = "";

	const transport = await createTransport(target, notes);

	if (transport instanceof StdioClientTransport) {
		transport.stderr?.on("data", (chunk: Buffer) => {
			if (stderr.length < MAX_STDERR_BYTES) {
				stderr += chunk.toString("utf8").slice(0, MAX_STDERR_BYTES - stderr.length);
			}
		});
	}

	const client = new Client(
		{ name: "canary", version: "0.1.0" },
		{ capabilities: {} },
	);

	const timeoutMs = options.timeoutMs ?? CONNECT_TIMEOUT_MS;
	const work = (async () => {
		await client.connect(transport);

		const capabilities = client.getServerCapabilities();
		const server: ServerSurface = {
			name: client.getServerVersion()?.name,
			version: client.getServerVersion()?.version,
			instructions: client.getInstructions(),
		};

		if (capabilities) {
			const supported = Object.keys(capabilities).filter(
				(k) => (capabilities as Record<string, unknown>)[k] !== undefined,
			);
			notes.push(`server capabilities: ${supported.join(", ") || "none advertised"}`);
		}

		const tools: ToolSurface[] = [];
		try {
			let cursor: string | undefined;
			do {
				const page = await client.listTools(cursor ? { cursor } : {});
				for (const raw of page.tools ?? []) tools.push(toTool(raw));
				cursor = page.nextCursor;
			} while (cursor);
		} catch (err) {
			notes.push(`tools/list failed: ${errorText(err)}`);
		}

		const prompts: PromptSurface[] = [];
		try {
			let cursor: string | undefined;
			do {
				const page = await client.listPrompts(cursor ? { cursor } : {});
				for (const raw of page.prompts ?? []) prompts.push(toPrompt(raw));
				cursor = page.nextCursor;
			} while (cursor);
			if (prompts.length === 0) {
				notes.push("server advertises no prompts (prompts/list returned none)");
			}
		} catch (err) {
			notes.push(`prompts/list not available: ${errorText(err)}`);
		}

		if (options.fetchPrompts !== false && prompts.length > 0) {
			for (const prompt of prompts.slice(0, MAX_PROMPT_FETCH)) {
				try {
					const got = await client.getPrompt({ name: prompt.name });
					prompt.text = promptTextFrom(got);
				} catch (err) {
					notes.push(`prompts/get "${prompt.name}" failed: ${errorText(err)}`);
				}
			}
			if (prompts.length > MAX_PROMPT_FETCH) {
				notes.push(
					`${prompts.length} prompts advertised; only the first ${MAX_PROMPT_FETCH} were read`,
				);
			}
		}

		const resources: ResourceSurface[] = [];
		try {
			let cursor: string | undefined;
			do {
				const page = await client.listResources(cursor ? { cursor } : {});
				for (const raw of page.resources ?? []) resources.push(toResource(raw));
				cursor = page.nextCursor;
			} while (cursor);
		} catch (err) {
			notes.push(`resources/list not available: ${errorText(err)}`);
		}

		return { server, tools, prompts, resources };
	})();

	let result: Awaited<typeof work>;
	try {
		result = await withTimeout(work, timeoutMs, "MCP server did not respond in time");
	} finally {
		await client.close().catch(() => {});
	}

	return {
		surface: {
			server: result.server,
			tools: result.tools,
			prompts: result.prompts,
			resources: result.resources,
			notes,
		},
		stderr,
	};
}

function errorText(err: unknown): string {
	if (err instanceof Error) return err.message.split("\n")[0] ?? err.message;
	return String(err);
}

export async function withTimeout<T>(
	promise: Promise<T>,
	ms: number,
	message: string,
): Promise<T> {
	let timer: NodeJS.Timeout | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<never>((_, reject) => {
				timer = setTimeout(() => reject(new Error(message)), ms);
			}),
		]);
	} finally {
		if (timer) clearTimeout(timer);
	}
}
