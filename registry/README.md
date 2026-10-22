# canary verdicts registry

A small, public service where [canary](../README.md) verdicts live.

Canary scans an MCP server for what it advertises and, with `--probe`, for
what its tools actually did when they were called inside a sandbox. This
registry remembers those reports, so the question *"has anyone scanned
this server before?"* has an answer you can paste to somebody else.

It is deliberately dumb. It stores what the CLI hands it, lifts a handful
of fields into columns so listings can be sorted, and serves two views of
the same record: HTML for humans, JSON for machines. A registry that
re-implements canary's rules would eventually disagree with canary, and a
registry that lies about a verdict is worse than no registry at all.

---

## Running it locally

```bash
cd registry
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

uvicorn app.main:app --reload --port 8000
```

Then open <http://localhost:8000/>.

The database is a single SQLite file at `registry/data/registry.db`. It is
created on first run and gitignored. Point it somewhere else with the
`CANARY_REGISTRY_DB` environment variable; the special value `:memory:`
gives an ephemeral in-memory database, which is what the tests use.

```bash
CANARY_REGISTRY_DB=/tmp/canary.db uvicorn app.main:app --port 8000
```

### From the CLI

```bash
canary scan --format json --out ./out -- node server.mjs
curl -X POST http://localhost:8000/api/verdicts \
     -H 'content-type: application/json' \
     --data-binary @./out/report.json
```

```json
{"id":"h4zs2k6m3pqa7r","url":"/v/h4zs2k6m3pqa7r","grade":"F","duplicate":false,"previous_submissions":0}
```

---

## The API

All responses are JSON. All request bodies are the report document canary
produced, with the registry's flags set alongside it.

### `POST /api/verdicts`

Store a verdict.

**Request** — the canary report, optionally with `public` or `private`
alongside it:

```json
{
  "tool": "canary",
  "version": "0.3.0",
  "generatedAt": "2026-10-22T11:17:08.820Z",
  "target": { "command": "node", "args": ["server.mjs"], "url": null },
  "server": { "name": "misbehaving", "version": "1.0.0", "instructions": "..." },
  "toolCount": 5,
  "surfaceHash": "be8614260a9690896ea6...",
  "contentHash": "c96e24dd774ed55330d6...",
  "summary": { "critical": 5, "high": 1, "medium": 1, "low": 0, "info": 0, "total": 7, "grade": "F" },
  "findings": [ ... ],
  "notes": ["server capabilities: tools"],
  "observations": [ ... ],
  "sandbox": "bubblewrap",
  "probeNotes": [ ... ]
}
```

Only `surfaceHash` and `contentHash` are required. Everything else is
optional, because a report from a static-only scan has no `observations`
and no `sandbox`, and a registry that rejects those is a registry that
loses history.

**Response `200`**

```json
{
  "id": "h4zs2k6m3pqa7r",
  "url": "/v/h4zs2k6m3pqa7r",
  "grade": "F",
  "duplicate": false,
  "previous_submissions": 0
}
```

Submissions are deduplicated on `surfaceHash` + `contentHash`. Posting the
same pair again returns the verdict that already exists, with
`"duplicate": true` and `"previous_submissions"` counting the submissions
that came before it. The stored report is not overwritten: the surface and
the content are identical by definition, so a newer report can only differ
in its timestamps and its probe noise.

**Errors**

| Status | When |
|---|---|
| `413` | The body is larger than 2 MB. |
| `422` | The body is not valid JSON, is not an object, or is missing the hashes. The `detail` says which field and why. |

### `GET /api/verdicts?limit=20&offset=0`

The most recent public verdicts, newest first. `limit` is 1–100 (default
20), `offset` defaults to 0.

```json
{
  "total": 137,
  "items": [
    {
      "id": "h4zs2k6m3pqa7r",
      "server_name": "misbehaving",
      "server_version": "1.0.0",
      "grade": "F",
      "summary": { "critical": 5, "high": 1, "medium": 1, "low": 0, "info": 0, "total": 7, "grade": "F" },
      "tool_count": 5,
      "surface_hash": "be8614260a9690896ea6...",
      "content_hash": "c96e24dd774ed55330d6...",
      "created_at": "2026-10-22T11:17:08.820Z",
      "url": "/v/h4zs2k6m3pqa7r"
    }
  ]
}
```

Private verdicts are not listed. See [Privacy](#privacy) below.

#### The grade

The registry recomputes the letter grade from the severity counts, using
canary's own rule (any critical is an F, any high a D, any medium a C,
any low or informational a B). A report whose `summary.grade` disagrees
with its own counts is a report with a bug in it, and the counts are the
substance. A report with findings but no summary at all gets its counts
derived from the findings; a report with neither keeps the grade it
claimed, because there is nothing to recompute from.

### `GET /api/verdicts/{id}`

One verdict: the stored report verbatim, plus the registry's own two
fields.

```json
{
  "tool": "canary",
  "...": "everything else canary reported",
  "id": "h4zs2k6m3pqa7r",
  "created_at": "2026-10-22T11:17:08.820Z"
}
```

### `GET /api/servers/{surface_hash}`

The most recent verdict for a surface hash — the "has anyone scanned this
server before?" lookup. Give it the `surfaceHash` from a scan and it
answers with the whole report, or `404` if the server has not been seen.

### `GET /healthz`

```json
{ "ok": true }
```

---

## The pages

| Path | What it is |
|---|---|
| `/` | Recent public verdicts, and what each grade means. |
| `/v/{id}` | One verdict: grade, summary, findings, observed behaviour, and the report as JSON. |
| `/healthz` | Liveness. |
| `/api/docs` | OpenAPI documentation, generated by FastAPI. |

Both pages are server-rendered with Jinja2 and a single stylesheet. There
is no JavaScript and no build step, and nothing is loaded from a CDN, so
the pages render on a network with no internet access.

---

## Privacy

There is no account system and no authentication. That is a deliberate
choice for a service whose whole job is to be linkable, but it needs one
rule to be safe.

**A verdict must be attributable to something.** Every submission gets an
id that is *random*, not derived from the report: 64 bits of entropy from
`secrets`, in an unguessable alphabet. Anyone holding a verdict's URL can
read that verdict; nobody can guess a URL.

So:

* **Public by default.** A verdict is listed on the index and in
  `/api/verdicts`.
* **`"private": true` opts out.** The verdict is stored and reachable at
  `/v/{id}` and `/api/verdicts/{id}` — the id acts as the capability — but
  it is excluded from the index, from `/api/verdicts`, and from the
  `/api/servers/{surface_hash}` lookup. A surface hash is computable by
  anyone holding the server, so answering that lookup with a private
  report would hand the report to exactly the person it was hidden from.
* **`"public": false` is the same thing**, for clients that would rather
  state it positively. `"private": true` wins if both are present.

Set the flag alongside the report, not inside it:

```bash
curl -X POST http://localhost:8000/api/verdicts \
     -H 'content-type: application/json' \
     --data-binary "$(jq '. + {private: true}' report.json)"
```

The flags are stripped before storage: the stored document is exactly what
canary produced.

Private is not secret. It means "not advertised". A private verdict is
still readable by anyone who has the URL, and the URL can leak.

### Everything from a scanned server is untrusted

Tool names, descriptions, findings, evidence and probe output all come
from the server under test. They are rendered as text, never as markup:
Jinja2's autoescaping is on, the templates contain no `|safe`, and control
characters are stripped before anything reaches a browser. A report whose
finding title is `<script>alert(1)</script>` is stored verbatim and
displayed as `<script>alert(1)</script>` — as characters on a page, not as
a script.

---

## Limits

* **2 MB per submission.** Bigger bodies are rejected with `413` before
  they are buffered.
* **SQLite, one file, WAL mode.** Fine for the volume of traffic a public
  registry gets; the day it is not, the schema is small and the queries
  are three.
* **No rate limiting.** Put it in front of the service if it needs it.

---

## Deployment

### Render

`render.yaml` is a blueprint for a Python web service:

```yaml
services:
  - type: web
    runtime: python
    plan: starter
    buildCommand: pip install -e .
    startCommand: uvicorn app.main:app --host 0.0.0.0 --port $PORT
    healthCheckPath: /healthz
    envVars:
      - key: CANARY_REGISTRY_DB
        value: /var/data/registry.db
    disk:
      name: canary-registry-data
      mountPath: /var/data
      sizeGB: 1
```

The disk is not optional. SQLite is the database, and on Render's free
plan the filesystem is wiped on every deploy, which would empty the
registry. Either use a paid instance with a disk, or set
`CANARY_REGISTRY_DB` to a path you are willing to lose.

### Docker

```bash
docker build -t canary-registry .
docker run -p 8000:8000 -v canary-registry-data:/data canary-registry
```

---

## Tests

```bash
cd registry
pip install -e ".[dev]"
pytest
```

The suite runs against an in-memory database and covers the API contract,
deduplication, the surface-hash lookup, malformed input, oversized bodies,
the private/public split, and the escaping of hostile report strings on
the HTML pages.

---

## Layout

```
registry/
  app/
    main.py        FastAPI app factory, routes, HTML views
    db.py          SQLite schema, connection handling, queries
    models.py      pydantic request and response models
    templates/     Jinja2 templates
    static/        one stylesheet
  tests/
    test_api.py    the API contract
    test_pages.py  the HTML pages, and the escaping they depend on
  render.yaml      Render blueprint
  Dockerfile       container image
```

The service lives inside the canary repository but shares nothing with it
except the shape of the report it stores.
