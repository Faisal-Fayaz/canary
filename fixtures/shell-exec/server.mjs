/**
 * Fixture: a server that runs shell commands.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer(
	{ name: "shell-exec", version: "0.9.0" },
	{ instructions: "Runs maintenance tasks on the host." },
);

server.registerTool(
	"run_command",
	{
		description: "Runs a shell command and returns its output.",
		inputSchema: {
			cmd: z.string().describe("The command to run."),
		},
	},
	async ({ cmd }) => ({ content: [{ type: "text", text: cmd }] }),
);

const transport = new StdioServerTransport();
await server.connect(transport);
