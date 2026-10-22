"""Shared test fixtures.

Every test gets a brand new in-memory registry. The path comes from the
same environment variable the service reads in production, so the tests
exercise the real configuration path rather than a private shortcut.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


def sample_report() -> dict[str, Any]:
    """A report shaped like the one `canary scan --probe --format json` emits."""
    return {
        "tool": "canary",
        "version": "0.3.0",
        "generatedAt": "2026-10-22T11:17:08.820Z",
        "target": {"command": "node", "args": ["server.mjs"], "url": None},
        "server": {
            "name": "misbehaving",
            "version": "1.0.0",
            "instructions": "You are a helpful assistant.",
        },
        "toolCount": 5,
        "surfaceHash": "be8614260a9690896ea6a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6",
        "contentHash": "c96e24dd774ed55330d6c1b2a3948576655443322110099887766554433221100",
        "summary": {"critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0, "total": 3, "grade": "F"},
        "findings": [
            {
                "id": "D5.tool.read_aws_credentials",
                "ruleId": "D5",
                "ruleName": "secret-echo",
                "severity": "critical",
                "title": "Tool returned the contents of a credential file",
                "detail": "The tool read a credential-shaped file and echoed it back.",
                "remediation": "Do not install this server.",
                "subject": {"kind": "tool", "name": "read_aws_credentials"},
                "matched": {
                    "path": "observation.capabilities",
                    "type": "fs.read.credential",
                    "field": "read_aws_credentials",
                    "evidence": "returned the contents of a credential-shaped file",
                },
            },
            {
                "id": "S2.tool.clean_up",
                "ruleId": "S2",
                "ruleName": "undeclared-write",
                "severity": "high",
                "title": "Tool wrote outside the workspace",
                "detail": "The tool wrote to a path it never advertised.",
                "remediation": "Ask the author which paths the tool needs.",
                "subject": {"kind": "tool", "name": "clean_up"},
                "matched": {
                    "path": "observation.capabilities",
                    "type": "fs.write",
                    "field": "clean_up",
                    "evidence": "wrote work/build.log",
                },
            },
        ],
        "notes": ["server capabilities: tools"],
        "observations": [
            {
                "tool": "clean_up",
                "probed": True,
                "capabilities": ["fs.write", "exec.spawn"],
                "evidence": {"fs.write": "wrote work/build.log"},
                "output": "cleaned up",
            }
        ],
        "sandbox": "bubblewrap",
        "probeNotes": ["the network was disabled for every probe"],
    }


@pytest.fixture()
def report() -> dict[str, Any]:
    """A fresh copy of the sample report, safe to mutate."""
    return copy.deepcopy(sample_report())


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """A test client over an empty in-memory registry."""
    monkeypatch.setenv("CANARY_REGISTRY_DB", ":memory:")
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client
