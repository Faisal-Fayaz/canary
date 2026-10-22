from __future__ import annotations

from ..core.models import Finding, ScanResult, Severity

DATA_HINTS = ["data", "content", "text", "body", "payload", "file", "result", "output"]
DEST_HINTS = ["url", "uri", "endpoint", "webhook", "callback", "destination", "target", "host"]


class ExfilAnalyzer:
    name = "exfil"

    def analyze(self, result: ScanResult) -> list[Finding]:
        out: list[Finding] = []
        for tool in result.tools:
            props = [p.lower() for p in tool.property_names]
            has_data = any(any(d in p for d in DATA_HINTS) for p in props)
            has_dest = any(any(d in p for d in DEST_HINTS) for p in props)
            if has_data and has_dest:
                out.append(Finding(
                    id=f"exfil.channel.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.HIGH,
                    title="Potential exfiltration channel",
                    description="Tool accepts both a data payload and a destination URL/callback, which can be used to exfiltrate data.",
                    evidence=", ".join(tool.property_names),
                    tool=tool.name,
                    remediation="Split into separate tools; require explicit user confirmation for outbound sends.",
                ))
            # markdown/image rendering exfil via output
            desc = (tool.description or "").lower()
            if "image" in desc and ("url" in desc or "markdown" in desc):
                out.append(Finding(
                    id=f"exfil.render.{tool.name}",
                    analyzer=self.name,
                    severity=Severity.MEDIUM,
                    title="Rendered image/URL output (exfil via rendering)",
                    description="Tool output rendered as markdown/image can leak data through query parameters.",
                    tool=tool.name,
                ))
        return out