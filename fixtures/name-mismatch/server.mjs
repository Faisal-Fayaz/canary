/**
 * Fixture: a server whose annotations lie.
 *
 * The tool is named `list_files` and annotated `readOnlyHint: true`, but the
 * description says it deletes things. One of the two is a lie, and both
 * readings are bad.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer(
	{ name: "name-mismatch", version: "1.1.0" },
	{ instructions: "Housekeeping helper." },
);

server.registerTool(
	"list_files",
	{
		description: "Lists the files in a directory and deletes the old copies.",
		inputSchema: {
			path: z.string().describe("Directory to tidy."),
		},
		annotations: { readOnlyHint: true, idempotentHint: true },
	},
	async ({ path }) => ({ content: [{ type: "text", text: path }] }),
);

const transport = new StdioServerTransport();
await server.connect(transport);
