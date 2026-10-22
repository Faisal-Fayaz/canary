from __future__ import annotations

import json

from ..core.models import ScanResult

SARIF_LEVEL = {"info": "note", "low": "note", "medium": "warning", "high": "error", "critical": "error"}


def to_sarif(result: ScanResult) -> dict:
    rules = []
    results = []
    seen = set()
    for f in result.findings:
        if f.id not in seen:
            seen.add(f.id)
            rules.append({
                "id": f.id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "defaultConfiguration": {"level": SARIF_LEVEL[f.severity.value]},
            })
        results.append({
            "ruleId": f.id,
            "level": SARIF_LEVEL[f.severity.value],
            "message": {"text": f"{f.title}" + (f" (tool: {f.tool})" if f.tool else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": result.target}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "canary", "version": "0.1.0", "rules": rules}},
            "results": results,
            "properties": {"risk_score": result.risk_score, "verdict": result.verdict},
        }],
    }


def to_sarif_json(result: ScanResult, indent: int = 2) -> str:
    return json.dumps(to_sarif(result), indent=indent)