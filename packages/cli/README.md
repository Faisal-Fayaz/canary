# canary

> An MCP server is a package with an API and no lockfile.
> `canary` is the lockfile.

Scan an MCP server **before** your agent trusts it. Canary connects to the
server, collects everything it advertises, evaluates it against a rule set,
and — with `--probe` — calls its tools inside a sandbox to see what they
actually do.

```bash
npm install -g mcp-canary
canary scan -- npx -y some-mcp-server
```

```bash
canary scan --probe -- node ./server.mjs     # what does it DO?
canary policy --report report.json           # what should it be allowed to do?
canary verify --lock canary.lock -- ...      # has it changed since approval?
```

Full documentation, the rule set, and the toolwall policy handoff:
<https://github.com/Faisal-Fayaz/canary>

## What it finds

| | |
|---|---|
| `S1`–`S15` | static: prompt injection in descriptions, hidden tools, unbounded paths, credential-shaped tools, shell and network access, annotation lies, invisible characters, encoded payloads |
| `D1`–`D6` | behavioural: reads outside its root, reaches the network, starts a process, reads the environment, returns a credential file, contradicts its own annotations |

## License

MIT
