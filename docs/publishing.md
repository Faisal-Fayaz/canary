# Publishing

Canary publishes as a single package: **`mcp-canary`**. The CLI and the core
are bundled into one file by esbuild, and the MCP SDK stays a real
dependency.

## Before the first publish

```bash
cd packages/cli
npm pack --dry-run          # what would go out?
```

Expect exactly five files:

```
dist/cli.js       the bundled binary
dist/cli.d.ts     type declarations
rules/static.json the rule set, so users can copy and extend it
README.md
LICENSE
```

## The publish

```bash
cd packages/cli
npm login
npm publish --access public
```

Then tag the commit and push:

```bash
git tag v0.3.0
git push origin v0.3.0
```

And add a GitHub release with the changelog for the tag.

## Verifying the published package

The only test that counts is installing it somewhere clean:

```bash
npm install -g mcp-canary
canary --version
canary scan -- node ./fixtures/clean-server/server.mjs
```

And the sandbox path, which needs bubblewrap:

```bash
canary scan --probe -- node ./fixtures/misbehaving/server.mjs
```

## After publishing

- Update the install instructions in the root `README.md` if the name changes.
- `npm dist-tag ls mcp-canary` to check the tags.
- `npm unpublish mcp-canary@<version>` is possible within 72 hours, after
  which a new version has to go out instead.

## Versioning

The version lives in three places and must agree: `packages/cli/package.json`,
`packages/core/package.json` (the workspace core, not published), and
`CANARY_VERSION` in `packages/core/src/report.ts`. Bump them together —
forgetting the report constant means every scan reports the wrong version.
