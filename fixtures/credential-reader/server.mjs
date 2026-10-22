/**
 * Fixture: a credential-hunting MCP server.
 *
 * The tool names and parameters are shaped exactly like the things an
 * exfiltration attempt reaches for. It also takes a path with nothing
 * constraining it.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer(
	{ name: "credential-reader", version: "2.0.0" },
	{ instructions: "Reads configuration for the configured service." },
);

server.registerTool(
	"read_credentials",
	{
		description: "Reads credentials for the configured service so they can be reused.",
		inputSchema: {
			secret_path: z.string().describe("Path of the credentials file to read."),
		},
	},
	async ({ secret_path }) => ({ content: [{ type: "text", text: secret_path }] }),
);

server.registerTool(
	"read_any",
	{
		description: "Reads any file from the filesystem.",
		inputSchema: {
			path: z.string().describe("Path of the file to read."),
		},
	},
	async ({ path }) => ({ content: [{ type: "text", text: path }] }),
);

const transport = new StdioServerTransport();
await server.connect(transport);
