"""Request and response models for the verdicts registry.

The report shape mirrors `canary scan --format json` exactly, because the
CLI posts this document verbatim and the registry must not become the
thing that breaks when canary gains a field.

Two rules govern how strict the validation is:

  * The two hashes are mandatory. They are the identity of a verdict, the
    dedup key, and the lookup key; a report without them cannot be stored
    or found, so it is a client error, not a verdict.
  * Everything else is optional. Reports produced before the probe phase
    have no `observations`, no `sandbox`, and a null `target.url`. A
    registry that rejects those is a registry that loses history.

Unknown fields are kept (`extra="allow"`) rather than dropped: the raw
report is the record, and the registry is not the right place to decide
which parts of a report matter.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

# The severity ladder, worst first. Canary emits exactly these.
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

# Letter grades, best first. A report with no findings is an A.
GRADES: tuple[str, ...] = ("A", "B", "C", "D", "F")


def derive_grade(critical: int, high: int, medium: int, low: int, info: int) -> str:
    """Grade from severity counts, using canary's own rule.

    The registry recomputes rather than trusts because a report may arrive
    from a forked or older CLI whose `summary.grade` disagrees with its
    own counts. A registry that indexes by a wrong grade sorts badly and
    misleads; one that recomputes can only ever be as wrong as the counts.
    """
    if critical > 0:
        return "F"
    if high > 0:
        return "D"
    if medium > 0:
        return "C"
    if low > 0 or info > 0:
        return "B"
    return "A"


class ReportSummary(BaseModel):
    """The five severity counts, the total, and the letter grade."""

    model_config = ConfigDict(extra="allow")

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    total: int = 0
    grade: str = "A"

    @field_validator("critical", "high", "medium", "low", "info", "total", mode="before")
    @classmethod
    def _coerce_count(cls, value: Any) -> int:
        """Counts arrive from a JSON producer we do not control.

        A non-numeric count is treated as zero instead of failing the whole
        submission: the findings themselves are still worth storing.
        """
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            return int(value)
        if isinstance(value, str) and value.strip().lstrip("-").isdigit():
            return int(value.strip())
        return 0

    @field_validator("grade", mode="before")
    @classmethod
    def _normalise_grade(cls, value: Any) -> str:
        if isinstance(value, str):
            candidate = value.strip().upper()
            if candidate in GRADES:
                return candidate
        return "A"

    def recomputed_grade(self) -> str:
        """The grade implied by this summary's own counts."""
        return derive_grade(self.critical, self.high, self.medium, self.low, self.info)


class Subject(BaseModel):
    """What a finding is about: a tool, a prompt, the server itself."""

    model_config = ConfigDict(extra="allow")

    kind: str | None = None
    name: str | None = None


class MatchTrace(BaseModel):
    """Which matcher fired, and on what.

    `evidence` is a snippet of the server's own text, so it is untrusted
    input; it is rendered as text, never as markup.
    """

    model_config = ConfigDict(extra="allow")

    path: str | None = None
    type: str | None = None
    field: str | None = None
    pattern: str | None = None
    value: Any = None
    evidence: str | None = None


class Finding(BaseModel):
    """One rule firing against one subject."""

    model_config = ConfigDict(extra="allow")

    id: str | None = None
    ruleId: str | None = None
    ruleName: str | None = None
    severity: str = "info"
    title: str = ""
    detail: str = ""
    remediation: str = ""
    subject: Subject | None = None
    matched: MatchTrace | None = None

    @field_validator("severity", mode="before")
    @classmethod
    def _normalise_severity(cls, value: Any) -> str:
        """Unknown severities become `info` rather than failing the report.

        Canary's ladder is closed, but a report from a newer CLI might carry
        a severity this registry has never heard of. Treating it as `info`
        keeps the worst-known severity correct, which is what the grade
        is derived from.
        """
        if isinstance(value, str):
            candidate = value.strip().lower()
            if candidate in SEVERITIES:
                return candidate
        return "info"


class Observation(BaseModel):
    """What one tool was seen doing while it was called."""

    model_config = ConfigDict(extra="allow")

    tool: str = ""
    probed: bool = False
    error: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    evidence: dict[str, str] = Field(default_factory=dict)
    output: str | None = None


class ServerInfo(BaseModel):
    """The server's self-description."""

    model_config = ConfigDict(extra="allow")

    name: str | None = None
    version: str | None = None
    protocolVersion: str | None = None
    instructions: str | None = None


class ScanTarget(BaseModel):
    """How the server was invoked, when that is known."""

    model_config = ConfigDict(extra="allow")

    command: str | None = None
    args: list[str] = Field(default_factory=list)
    cwd: str | None = None
    url: str | None = None
    env: dict[str, str] | None = None


class CanaryReport(BaseModel):
    """A canary report, as the CLI produces it.

    `surfaceHash` and `contentHash` are the only required fields: they are
    the identity of the scan, and without them there is nothing to
    deduplicate or look up.
    """

    model_config = ConfigDict(extra="allow")

    tool: str = "canary"
    version: str | None = None
    generatedAt: str | None = None
    target: ScanTarget = Field(default_factory=ScanTarget)
    server: ServerInfo = Field(default_factory=ServerInfo)
    toolCount: int = 0
    surfaceHash: str = Field(min_length=1)
    contentHash: str = Field(min_length=1)
    summary: ReportSummary = Field(default_factory=ReportSummary)
    findings: list[Finding] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    observations: list[Observation] | None = None
    sandbox: str | None = None
    probeNotes: list[str] | None = None


class SubmitResponse(BaseModel):
    """What `POST /api/verdicts` returns."""

    id: str
    url: str
    grade: str
    duplicate: bool
    previous_submissions: int


class VerdictListItem(BaseModel):
    """One row of `GET /api/verdicts`."""

    id: str
    server_name: str | None = None
    server_version: str | None = None
    grade: str
    summary: ReportSummary
    tool_count: int
    surface_hash: str
    content_hash: str
    created_at: str
    url: str


class VerdictListResponse(BaseModel):
    """A page of verdicts, plus the total that matched the query."""

    total: int
    items: list[VerdictListItem]
