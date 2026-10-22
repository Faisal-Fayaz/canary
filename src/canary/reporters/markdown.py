from __future__ import annotations

from ..core.models import ScanResult, SEVERITY_ORDER


def to_markdown(result: ScanResult) -> str:
    lines = []
    lines.append(f"# Canary report — {result.server.name or result.target}")
    lines.append("")
    lines.append(f"- **Transport:** {result.transport}")
    lines.append(f"- **Target:** `{result.target}`")
    lines.append(f"- **Risk score:** {result.risk_score}/100")
    lines.append(f"- **Verdict:** `{result.verdict}`")
    lines.append(f"- **Tools:** {len(result.tools)}  **Resources:** {len(result.resources)}  **Prompts:** {len(result.prompts)}")
    lines.append(f"- **Scanned:** {result.scanned_at}")
    lines.append("")
    lines.append("## Findings")
    if not result.findings:
        lines.append("_No findings._")
        return "\n".join(lines) + "\n"
    # group by severity
    for sev in reversed(SEVERITY_ORDER):
        grp = [f for f in result.findings if f.severity.value == sev]
        if not grp:
            continue
        lines.append(f"### {sev.upper()} ({len(grp)})")
        for f in grp:
            lines.append(f"- **{f.title}**" + (f" — `{f.tool}`" if f.tool else ""))
            if f.description:
                lines.append(f"  - {f.description}")
            if f.evidence:
                lines.append(f"  - evidence: `{f.evidence[:200]}`")
            if f.remediation:
                lines.append(f"  - remediation: {f.remediation}")
        lines.append("")
    lines.append("## Tool inventory")
    for t in result.tools:
        ann = ", ".join(f"{k}={v}" for k, v in (t.annotations or {}).items()) or "none"
        lines.append(f"- `{t.name}` — {t.description[:80]}  _(annotations: {ann})_")
    return "\n".join(lines) + "\n"