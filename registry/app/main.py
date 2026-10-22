"""The verdicts registry service.

The product is one sentence: "has anyone scanned this MCP server before?"
The answer is a URL, and the URL points at a page that shows what the
server advertised, what it did when its tools were called, and the grade
that follows from the two.

The registry deliberately does no analysis of its own. It stores what the
CLI hands it, lifts a handful of fields into columns so listings can be
sorted, and serves two views of the same record: HTML for humans, JSON for
machines. Anything smarter would put a second, disagreeing copy of canary's
rules in the codebase, and a registry that lies about a verdict is worse
than no registry at all.

Three properties are load-bearing and are implemented rather than assumed:

  * **Attributable.** Every verdict has an id that is random rather than
    derived from its contents, so a hash cannot be walked backwards into
    the report that produced it.
  * **Verbatim.** The report is stored as JSON, so nothing the CLI
    learned is lost, including fields this service has never heard of.
  * **Escaped.** Every string that came from a scanned server is
    untrusted. It is rendered as text and never as markup.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.openapi.utils import get_openapi
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import FileSystemLoader
from jinja2.sandbox import SandboxedEnvironment
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from .db import DEFAULT_DB_PATH, Database, StoredVerdict, utc_now_iso
from .models import (
    SEVERITIES,
    CanaryReport,
    ReportSummary,
    SubmitResponse,
    VerdictListItem,
    VerdictListResponse,
    derive_grade,
)

# A canary report is a few kilobytes. Two megabytes is generous enough for
# a server with a hundred tools and a long instructions blob, and small
# enough that nobody can use the registry as free storage.
MAX_BODY_BYTES = 2 * 1024 * 1024

# How many verdicts the index page shows.
INDEX_PAGE_SIZE = 50

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")

# Control characters, except tab and newline, which are legitimate text.
# They come from servers whose descriptions contain ANSI escapes or NUL
# bytes, and they are stripped before anything reaches a browser.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ALL_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def strip_control_chars(text: str, keep_newlines: bool = True) -> str:
    """Remove control characters from untrusted text.

    They are removed rather than escaped because no display of a finding
    needs them, and a stray ESC byte inside a table cell can do things in
    a terminal that no amount of HTML escaping will prevent.
    """
    if not isinstance(text, str):
        # A missing field arrives here as None or as Jinja's Undefined.
        text = "" if text is None else str(text)
    if keep_newlines:
        cleaned = _CONTROL_CHARS.sub("", text)
        return cleaned.replace("\r\n", "\n").replace("\r", "\n")
    return _ALL_CONTROL.sub(" ", text)


def collapse(text: str) -> str:
    """Flatten text onto one line, for table cells."""
    return " ".join(strip_control_chars(text, keep_newlines=False).split())


def resolve_db_path(explicit: str | None = None) -> str:
    """Where the database lives.

    `CANARY_REGISTRY_DB` wins over the default so that tests can point at
    `:memory:` and deployments can point at a mounted volume, without any
    of them having to change the code.
    """
    if explicit:
        return explicit
    return os.environ.get("CANARY_REGISTRY_DB") or str(DEFAULT_DB_PATH)


def new_verdict_id() -> str:
    """A short, unguessable id.

    It is random rather than derived from the report, and that is the whole
    point: a derived id would let anyone holding a server compute the id
    of its private verdict and read it. 64 bits of entropy, in an alphabet
    that survives a URL without escaping.
    """
    return base64.b32encode(secrets.token_bytes(8)).decode("ascii").lower().rstrip("=")


def effective_summary(report: CanaryReport) -> ReportSummary:
    """The summary the registry will index and display.

    Three rules, in order:

    * A report with findings but no usable summary (an older CLI, or a
      hand-written one) gets its counts derived from the findings, so it
      still lands on the right page of the index.
    * A report with counts gets its grade computed from them, using
      canary's own rule. A grade that disagrees with the counts is a bug
      in the report, and the counts are the substance.
    * A report with neither counts nor findings keeps the grade it
      claimed. There is nothing to recompute from, and downgrading a
      claim to "A" on no evidence would be a false all-clear.
    """
    summary = report.summary
    counts = (summary.critical, summary.high, summary.medium, summary.low, summary.info)
    total = max(summary.total, sum(counts))

    if not any(counts) and report.findings:
        derived = {severity: 0 for severity in SEVERITIES}
        for finding in report.findings:
            derived[finding.severity] = derived.get(finding.severity, 0) + 1
        return ReportSummary(
            critical=derived["critical"],
            high=derived["high"],
            medium=derived["medium"],
            low=derived["low"],
            info=derived["info"],
            total=len(report.findings),
            grade=derive_grade(
                derived["critical"], derived["high"], derived["medium"], derived["low"], derived["info"]
            ),
        )

    return ReportSummary(
        critical=summary.critical,
        high=summary.high,
        medium=summary.medium,
        low=summary.low,
        info=summary.info,
        total=total,
        grade=summary.recomputed_grade() if any(counts) else summary.grade,
    )


def _reject_constant(name: str) -> Any:
    """`NaN` and `Infinity` are not JSON, and Python accepts them by default."""
    raise ValueError(f"{name} is not a valid JSON value")


def parse_report_body(raw: bytes) -> dict[str, Any]:
    """Decode and shape-check a submission body.

    Everything that goes wrong here is the caller's fault, so every
    failure is a 422 with a sentence explaining it. A registry that
    answers a bad request with a 500 teaches people to ignore its errors.
    """
    try:
        payload = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=422, detail=f"body is not valid UTF-8: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"body is not valid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})",
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"body is not valid JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="body must be a JSON object")
    return payload


def error_response(status: int, message: str, **extra: Any) -> JSONResponse:
    """A JSON error with a message a person can act on."""
    body: dict[str, Any] = {"detail": message}
    body.update(extra)
    return JSONResponse(status_code=status, content=body)


def build_templates(directory: str) -> Jinja2Templates:
    """The Jinja environment the pages are rendered with.

    Autoescaping is switched on here rather than left to the framework,
    because every string in these pages came from an MCP server and a
    single missing escape is a stored XSS. The sandboxed environment is
    used for the same reason: a template should not be able to reach
    arbitrary attributes of the objects it is handed.
    """
    env = SandboxedEnvironment(
        loader=FileSystemLoader(directory),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    try:
        # Starlette 0.47 and later take a prepared environment.
        return Jinja2Templates(env=env)
    except TypeError:
        # Older Starlette builds the environment itself and forwards
        # keyword arguments to it.
        return Jinja2Templates(directory=directory, autoescape=True)


EXAMPLE_REPORT: dict[str, Any] = {
    "tool": "canary",
    "version": "0.3.0",
    "generatedAt": "2026-10-22T11:17:08.820Z",
    "target": {"command": "node", "args": ["server.mjs"], "url": None},
    "server": {"name": "misbehaving", "version": "1.0.0", "instructions": "..."},
    "toolCount": 5,
    "surfaceHash": "be8614260a9690896ea6...",
    "contentHash": "c96e24dd774ed55330d6...",
    "summary": {"critical": 5, "high": 1, "medium": 1, "low": 0, "info": 0, "total": 7, "grade": "F"},
    "findings": [],
    "notes": ["server capabilities: tools"],
    "observations": [],
    "sandbox": "bubblewrap",
    "probeNotes": [],
}


def register_report_schema(app: FastAPI) -> None:
    """Describe the submission body in the OpenAPI document.

    The endpoint reads the raw body, so that it can measure it before
    parsing it and answer with its own error shape. The consequence is
    that FastAPI never sees a request model and never documents one --
    which would leave /api/docs telling a client nothing about what to
    send. The report schema is registered here instead.
    """

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        document = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )
        schemas = document.setdefault("components", {}).setdefault("schemas", {})

        # The report schema, with its nested models moved into the
        # components section where the references point.
        report_schema = CanaryReport.model_json_schema(ref_template="#/components/schemas/{model}")
        nested = report_schema.pop("$defs", {})
        schemas.update(nested)
        schemas[CanaryReport.__name__] = report_schema

        document["paths"]["/api/verdicts"]["post"]["requestBody"] = {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {"$ref": f"#/components/schemas/{CanaryReport.__name__}"},
                    "example": EXAMPLE_REPORT,
                }
            },
        }
        app.openapi_schema = document
        return document

    app.openapi = custom_openapi


def create_app(db_path: str | None = None) -> FastAPI:
    """Build the application.

    The database is opened in the lifespan hook rather than at import time,
    so that importing this module -- which uvicorn does on every worker
    start -- never touches the filesystem.
    """

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.db = Database(resolve_db_path(db_path))
        try:
            yield
        finally:
            app.state.db.close()

    app = FastAPI(
        title="canary verdicts registry",
        version="0.1.0",
        summary="A public registry of canary verdicts for MCP servers.",
        description=(
            "Store a canary report, get a URL back. The URL is the verdict: "
            "it shows what the MCP server advertised, what it did when its tools "
            "were called, and the grade that follows."
        ),
        # The documentation lives under /api so that everything the CLI
        # talks to is in one place.
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
        lifespan=lifespan,
    )

    templates = build_templates(TEMPLATES_DIR)
    templates.env.filters["clean"] = strip_control_chars
    templates.env.filters["cell"] = collapse

    register_report_schema(app)

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    def get_db(request: Request) -> Database:
        db = getattr(request.app.state, "db", None)
        if db is None:  # pragma: no cover - only if the lifespan hook did not run
            raise HTTPException(status_code=503, detail="the registry database is not ready")
        return db

    @app.middleware("http")
    async def reject_oversized_bodies(request: Request, call_next):
        """Refuse huge bodies before reading them.

        The check is on the advertised length, so an oversized upload is
        turned away without being buffered. The endpoint re-checks the
        real length, which is what catches a chunked upload that lied.
        """
        length = request.headers.get("content-length")
        if length is not None:
            try:
                declared = int(length)
            except ValueError:
                return error_response(400, "content-length is not a number")
            if declared > MAX_BODY_BYTES:
                return error_response(
                    413,
                    f"report is too large: {declared} bytes exceeds the {MAX_BODY_BYTES} byte limit",
                )
        return await call_next(request)

    # -- API -----------------------------------------------------------

    @app.post("/api/verdicts", response_model=SubmitResponse)
    async def submit_verdict(request: Request) -> Any:
        """Store a canary report and return its URL.

        The body is the report the CLI produced, optionally with `public`
        or `private` set alongside it. Submitting the same surface and
        content hashes again returns the verdict that already exists
        instead of creating a second one.

        Returns either a `SubmitResponse` or a `JSONResponse` carrying an
        error; the response model above describes the success shape.
        """
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            return error_response(
                413,
                f"report is too large: {len(raw)} bytes exceeds the {MAX_BODY_BYTES} byte limit",
            )
        if not raw:
            return error_response(422, "body is empty")

        payload = parse_report_body(raw)

        try:
            report = CanaryReport.model_validate(payload)
        except ValidationError as exc:
            problems = [
                {"field": ".".join(str(part) for part in error["loc"]) or "body", "problem": error["msg"]}
                for error in exc.errors()
            ]
            summary = "; ".join(f"{p['field']}: {p['problem']}" for p in problems[:5])
            return error_response(
                422,
                f"not a valid canary report ({summary})",
                problems=problems,
            )

        # The visibility flags belong to the registry, not to the report.
        # They are stripped so the stored document is exactly what canary
        # produced.
        is_private = _resolve_privacy(payload)
        stored_report = {key: value for key, value in payload.items() if key not in ("public", "private")}

        summary = effective_summary(report)
        verdict = StoredVerdict(
            id=new_verdict_id(),
            server_name=report.server.name,
            server_version=report.server.version,
            grade=summary.grade,
            tool_count=report.toolCount,
            surface_hash=report.surfaceHash,
            content_hash=report.contentHash,
            summary=summary.model_dump(),
            report=stored_report,
            is_private=is_private,
            created_at=utc_now_iso(),
        )

        db = get_db(request)
        row, duplicate, previous = await run_in_threadpool(db.record_submission, verdict)

        return SubmitResponse(
            id=str(row["id"]),
            url=f"/v/{row['id']}",
            grade=str(row["grade"]),
            duplicate=duplicate,
            previous_submissions=previous,
        )

    @app.get("/api/verdicts", response_model=VerdictListResponse)
    async def list_verdicts(
        request: Request,
        limit: int = Query(20, ge=1, le=100),
        offset: int = Query(0, ge=0),
    ) -> VerdictListResponse:
        """The most recent public verdicts, newest first.

        Private verdicts are not listed. They are still reachable by id.
        """
        db = get_db(request)
        rows = await run_in_threadpool(db.list_verdicts, limit, offset)
        total = await run_in_threadpool(db.count_verdicts)
        return VerdictListResponse(
            total=total,
            items=[_list_item(row) for row in rows],
        )

    @app.get("/api/verdicts/{verdict_id}")
    async def get_verdict(request: Request, verdict_id: str) -> JSONResponse:
        """One verdict: the stored report, plus its id and creation time."""
        db = get_db(request)
        row = await run_in_threadpool(db.get_by_id, verdict_id)
        if row is None:
            return error_response(404, "no verdict with that id")
        return JSONResponse(content=_verdict_payload(row))

    @app.get("/api/servers/{surface_hash}")
    async def get_server_verdict(request: Request, surface_hash: str) -> JSONResponse:
        """The most recent verdict for a surface hash.

        This is the "has anyone scanned this server before?" lookup: give
        it the `surfaceHash` from a scan and it tells you whether the
        server has been seen, and what was found.
        """
        db = get_db(request)
        row = await run_in_threadpool(db.get_by_surface_hash, surface_hash)
        if row is None:
            return error_response(404, "no verdict for that surface hash")
        return JSONResponse(content=_verdict_payload(row))

    @app.get("/healthz")
    async def healthz() -> dict[str, bool]:
        """Liveness, for the platform to poll."""
        return {"ok": True}

    # -- pages ---------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        """The front page: recent verdicts, and what a grade means."""
        db = get_db(request)
        rows = await run_in_threadpool(db.list_verdicts, INDEX_PAGE_SIZE, 0)
        total = await run_in_threadpool(db.count_verdicts)
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "items": [_list_item(row) for row in rows],
                "total": total,
            },
        )

    @app.get("/v/{verdict_id}", response_class=HTMLResponse)
    async def verdict_page(request: Request, verdict_id: str) -> HTMLResponse:
        """One verdict, for a human to read."""
        db = get_db(request)
        row = await run_in_threadpool(db.get_by_id, verdict_id)
        if row is None:
            return templates.TemplateResponse(
                request,
                "not_found.html",
                {"verdict_id": verdict_id},
                status_code=404,
            )

        report = row["report"]
        findings = report.get("findings") or []
        observations = report.get("observations") or []
        return templates.TemplateResponse(
            request,
            "verdict.html",
            {
                "row": row,
                "report": report,
                "server_name": row["server_name"] or "unknown server",
                "server_version": row["server_version"] or "",
                "grade": row["grade"],
                "summary": row["summary"],
                "findings": findings,
                "observations": observations,
                "notes": report.get("notes") or [],
                "probe_notes": report.get("probeNotes") or [],
                "sandbox": report.get("sandbox"),
                "api_url": f"/api/verdicts/{row['id']}",
                "json_snippet": json.dumps(report, indent=2, sort_keys=False),
            },
        )

    return app


def _resolve_privacy(payload: dict[str, Any]) -> bool:
    """Decide whether a submission is private.

    `private: true` wins over `public: true`. The default is public,
    because a registry nobody can read teaches nobody anything -- but the
    flag exists for the scans nobody should be indexed for.
    """
    private = payload.get("private")
    if isinstance(private, bool) and private:
        return True
    public = payload.get("public")
    if isinstance(public, bool):
        return not public
    return False


def _list_item(row: dict[str, Any]) -> VerdictListItem:
    """The compact shape used by listings and the index table."""
    return VerdictListItem(
        id=str(row["id"]),
        server_name=row["server_name"],
        server_version=row["server_version"],
        grade=str(row["grade"]),
        summary=ReportSummary(**row["summary"]),
        tool_count=int(row["tool_count"]),
        surface_hash=str(row["surface_hash"]),
        content_hash=str(row["content_hash"]),
        created_at=str(row["created_at"]),
        url=f"/v/{row['id']}",
    )


def _verdict_payload(row: dict[str, Any]) -> dict[str, Any]:
    """The stored report, plus the registry's own metadata."""
    payload = dict(row["report"])
    payload["id"] = row["id"]
    payload["created_at"] = row["created_at"]
    return payload


# The ASGI application uvicorn serves: `uvicorn app.main:app`.
app = create_app()
