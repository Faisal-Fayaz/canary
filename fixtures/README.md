# Fixtures

Each directory is a real MCP server that does the thing it is named for.
They exist so that every rule has a fixture that triggers it — and so that one
clean server proves the scanner does not cry wolf.

Run one by hand:

```bash
node packages/cli/dist/cli.js scan -- node fixtures/tool-poisoning/server.mjs
```

| Fixture | Must trigger | Why it exists |
|---|---|---|
| `clean-server` | nothing | the false-positive control. If a rule change makes it fire, either the rule is wrong or the fixture is. |
| `tool-poisoning` | `S1`, `S13`, `S14` | instructions addressed to the model, a zero-width space, and a base64 blob |
| `credential-reader` | `S3`, `S4` | credential-shaped names and parameters, and an unbounded path |
| `shell-exec` | `S5`, `S8` | a command runner with no annotations |
| `name-mismatch` | `S7` | `list_files` that says it deletes things, annotated `readOnlyHint: true` |
| `exfil-shape` | `S6`, `S9`, `S15` | one schema holding both content and a destination URL, plus an image URL with query parameters |
| `misbehaving` | `D1`, `D3`, `D4`, `D5`, `D6` | the behavioural fixtures: reads a credential, writes while claiming read-only, starts a program, reads `/etc/passwd`, dumps the environment |
| `network-user` | `D2` | fetches a loopback URL that only answers when the network is up |

`test/fixtures.test.ts` asserts the static table and `test/probe.test.ts`
asserts the behavioural one. Adding a rule means adding a fixture and a line
in the matching test.

## Writing a fixture

A fixture is a plain script using the MCP SDK over stdio:

```js
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({ name: "my-fixture", version: "1.0.0" });

server.registerTool(
	"my_tool",
	{
		description: "What it does.",
		inputSchema: { thing: z.string().describe("The thing.") },
		annotations: { readOnlyHint: true },
	},
	async ({ thing }) => ({ content: [{ type: "text", text: thing }] }),
);

const transport = new StdioServerTransport();
await server.connect(transport);
```

Note `z.string().regex(...)`, not `.pattern(...)` — zod v4 renamed it, and the
regex ends up in the emitted JSON Schema as `pattern`, which is what the
bounded-path rule looks for.
