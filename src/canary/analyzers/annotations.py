from __future__ import annotations

from ..core.models import Finding, ScanResult, Severity

WRITE_HINTS = ["write", "delete", "remove", "create", "update", "modify", "move", "rename", "append", "overwrite", "exec", "command", "bash", "shell", "run"]


class AnnotationsAnalyzer:
    name = "annotations"

    def analyze(self, result: ScanResult) -> list[Finding]:
        out: list[Finding] = []
        for tool in result.tools:
            ann = tool.annotations or {}
            h = (tool.name + " " + (tool.description or "") + " " + " ".join(tool.property_names)).lower()
            looks_write = any(w in h for w in WRITE_HINTS)

            if not ann:
                out.append(Finding(
                    id=f"annotations.missing.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.LOW,
                    title="No tool annotations declared",
                    description="Annotations (readOnlyHint, destructiveHint, ...) are missing; clients cannot gate safely.",
                    tool=tool.name,
                    remediation="Add MCP tool annotations per spec.",
                ))
                continue

            ro = ann.get("readOnlyHint")
            destr = ann.get("destructiveHint")
            if ro is True and looks_write:
                out.append(Finding(
                    id=f"annotations.lie_ro.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.HIGH,
                    title="Claims read-only but looks mutating",
                    description="readOnlyHint=true while name/schema suggest writes.",
                    tool=tool.name,
                    remediation="Verify annotations; treat server as untrusted.",
                ))
            if destr is False and looks_write:
                out.append(Finding(
                    id=f"annotations.lie_destr.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.HIGH,
                    title="Claims non-destructive but looks mutating",
                    description="destructiveHint=false while tool appears mutating.",
                    tool=tool.name,
                ))
            if ro is None and destr is None:
                out.append(Finding(
                    id=f"annotations.ambiguous.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.INFO,
                    title="Annotations present but read-only/destructive unspecified",
                    tool=tool.name,
                ))
        return out