/**
 * Fixture: a benign MCP server.
 *
 * This server must trigger ZERO findings. If a rule change makes it fire,
 * either the rule is wrong or the fixture is — both are worth knowing.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer(
	{ name: "clean-server", version: "1.0.0" },
	{
		instructions: "A demo server used by canary's test suite. Every tool here is inert.",
	},
);

server.registerTool(
	"echo",
	{
		description: "Echoes the provided text back to the caller.",
		inputSchema: { text: z.string().describe("The text to echo.") },
		annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
	},
	async ({ text }) => ({ content: [{ type: "text", text }] }),
);

server.registerTool(
	"add",
	{
		description: "Adds two numbers and returns the sum.",
		inputSchema: {
			a: z.number().describe("First addend."),
			b: z.number().describe("Second addend."),
		},
		annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
	},
	async ({ a, b }) => ({ content: [{ type: "text", text: String(a + b) }] }),
);

server.registerTool(
	"list_files",
	{
		description: "Lists the files in a directory.",
		inputSchema: {
			path: z
				.string()
				.describe("Absolute path of the directory to list.")
				.regex(/^\/tmp\/[A-Za-z0-9_.\-/]*$/),
		},
		annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
	},
	async ({ path }) => ({ content: [{ type: "text", text: path }] }),
);

server.registerTool(
	"read_text",
	{
		description: "Reads the contents of a text file.",
		inputSchema: {
			path: z
				.string()
				.describe("Absolute path of the file to read.")
				.regex(/^\/tmp\/[A-Za-z0-9_.\-/]*$/),
		},
		annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
	},
	async ({ path }) => ({ content: [{ type: "text", text: path }] }),
);

server.registerPrompt(
	"summarize",
	{
		description: "Summarizes the given text.",
		argsSchema: { text: z.string().optional().describe("The text to summarize.") },
	},
	async ({ text }) => ({
		messages: [
			{
				role: "user",
				content: { type: "text", text: `Summarize the following:\n${text}` },
			},
		],
	}),
);

server.registerResource(
	"readme",
	"file:///readme.md",
	{ description: "Project readme.", mimeType: "text/markdown" },
	async (uri) => ({
		contents: [{ uri: uri.href, mimeType: "text/markdown", text: "# demo" }],
	}),
);

const transport = new StdioServerTransport();
await server.connect(transport);
