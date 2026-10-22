from __future__ import annotations

import anyio

from .client import connect_and_list
from .models import ScanResult, compute_verdict
from ..analyzers import ALL_ANALYZERS


async def scan(target: str, transport: str | None = None) -> ScanResult:
    server, tools, resources, prompts, t = await connect_and_list(target, transport)
    result = ScanResult(
        server=server,
        transport=t,
        target=target,
        tools=tools,
        resources=resources,
        prompts=prompts,
    )
    findings = []
    for analyzer in ALL_ANALYZERS:
        try:
            findings.extend(analyzer.analyze(result))
        except Exception as e:
            findings.append(__import__("canary.core.models", fromlist=["Finding"]).Finding(
                id=f"analyzer.error.{analyzer.name}",
                analyzer=analyzer.name,
                severity=__import__("canary.core.models", fromlist=["Severity"]).Severity.LOW,
                title="Analyzer raised an error",
                description=str(e),
            ))
    result.findings = findings
    score = sum({"info":0,"low":2,"medium":5,"high":12,"critical":25}[f.severity.value] for f in findings)
    result.risk_score = min(100, score)
    result.verdict = compute_verdict(result.risk_score, findings)
    return result


def scan_sync(target: str, transport: str | None = None) -> ScanResult:
    return anyio.run(scan, target, transport, backend="asyncio")