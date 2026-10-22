from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_WEIGHT: dict[str, int] = {
    "info": 0,
    "low": 2,
    "medium": 5,
    "high": 12,
    "critical": 25,
}

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


class Finding(BaseModel):
    id: str
    analyzer: str
    severity: Severity
    title: str
    description: str = ""
    evidence: str = ""
    tool: str | None = None
    remediation: str = ""


class ToolInfo(BaseModel):
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)

    @property
    def property_names(self) -> list[str]:
        props = self.input_schema.get("properties", {}) if isinstance(self.input_schema, dict) else {}
        return list(props.keys())

    @property
    def required(self) -> list[str]:
        req = self.input_schema.get("required", []) if isinstance(self.input_schema, dict) else []
        return list(req)


class ServerInfo(BaseModel):
    name: str = ""
    version: str = ""
    protocol_version: str = ""
    capabilities: dict[str, Any] = Field(default_factory=dict)


class ScanResult(BaseModel):
    server: ServerInfo
    transport: str
    target: str
    tools: list[ToolInfo] = Field(default_factory=list)
    resources: list[dict[str, Any]] = Field(default_factory=list)
    prompts: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    risk_score: int = 0
    verdict: str = "allow"  # allow | review | block
    scanned_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def compute_verdict(score: int, findings: list[Finding]) -> str:
    if any(f.severity == Severity.CRITICAL for f in findings):
        return "block"
    if score >= 60:
        return "block"
    if score >= 25:
        return "review"
    return "allow"