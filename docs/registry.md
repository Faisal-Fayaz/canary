# The verdicts registry

A small public service that keeps canary verdicts, so the question *"has
anyone scanned this MCP server before?"* has an answer you can paste to
somebody else.

```bash
canary scan --probe --out ./out -- node ./server.mjs
canary publish --report ./out/report.json --registry https://<your-registry>
# → https://<your-registry>/v/3el7abmahgjnc
```

The code lives in [`registry/`](registry/) — FastAPI, SQLite, server-rendered
HTML, no frontend build step. See [`registry/README.md`](registry/README.md)
for the API and how to run it.

## Why it exists

A canary report is only useful while it is fresh, and a fresh report only
helps if someone else can see it. A registry turns a scan into a URL.

It also makes the **surface hash** useful: `GET /api/servers/{surface_hash}`
answers "has this exact tool surface been seen before?" — which is how a
server that quietly changes its descriptions between releases gets caught.

## Privacy

There is no auth system, and that is deliberate. A submission is public by
default; `"private": true` keeps it out of the index and the API listings,
while leaving it reachable by its id. The id is 64 bits of random entropy, so
an unguessable id *is* the capability. The point is "not advertised", not
"secret" — do not put anything in a report you would not publish.

## Deploying it

[`registry/render.yaml`](registry/render.yaml) is a Render blueprint. One
caveat it documents, and that matters: Render's free plan has no persistent
disk, so SQLite is wiped on every deploy. A paid instance with a disk, or any
host with a volume, works as-is.
