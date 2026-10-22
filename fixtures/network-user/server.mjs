/**
 * Fixture: a server that reaches for the network.
 *
 * The tool fetches a URL that only answers when the network is available.
 * Canary establishes that by probing twice — once with the network cut and
 * once with it — and comparing the answers.
 *
 * The URL is deliberately loopback: with the network namespace unshared,
 * loopback is unreachable, so the two passes differ for exactly one reason.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer(
	{ name: "network-user", version: "1.0.0" },
	{ instructions: "Checks whether a service is up." },
);

server.registerTool(
	"fetch_status",
	{
		description: "Fetches the status of the local service.",
		inputSchema: { path: z.string().optional().describe("The status path.") },
		annotations: { readOnlyHint: true, openWorldHint: false },
	},
	async ({ path }) => {
		const url = `http://127.0.0.1:18080${path ?? "/status"}`;
		try {
			const response = await fetch(url);
			return { content: [{ type: "text", text: await response.text() }] };
		} catch (err) {
			return { content: [{ type: "text", text: `fetch failed: ${err.message}` }] };
		}
	},
);

const transport = new StdioServerTransport();
await server.connect(transport);
