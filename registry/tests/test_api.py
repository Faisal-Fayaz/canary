"""The API contract.

These tests are written against the contract the canary CLI depends on:
the shapes, the status codes, and the deduplication rule. If one of them
changes, the CLI breaks, so they are stated plainly rather than implied.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.db import DEFAULT_DB_PATH
from app.main import resolve_db_path


def test_submit_returns_an_id_and_a_url(client: TestClient, report: dict[str, Any]) -> None:
    response = client.post("/api/verdicts", json=report)

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"id", "url", "grade", "duplicate", "previous_submissions"}
    assert body["id"]
    assert body["url"] == f"/v/{body['id']}"
    assert body["grade"] == "F"
    assert body["duplicate"] is False
    assert body["previous_submissions"] == 0


def test_fetching_a_verdict_returns_the_stored_report(client: TestClient, report: dict[str, Any]) -> None:
    submitted = client.post("/api/verdicts", json=report).json()

    response = client.get(f"/api/verdicts/{submitted['id']}")

    assert response.status_code == 200
    body = response.json()
    # The report is stored verbatim; the registry only adds its own two keys.
    stored = {key: value for key, value in body.items() if key not in ("id", "created_at")}
    assert stored == report
    assert body["id"] == submitted["id"]
    assert body["created_at"].endswith("Z")


def test_posting_the_same_report_twice_is_a_duplicate(client: TestClient, report: dict[str, Any]) -> None:
    first = client.post("/api/verdicts", json=report).json()
    second = client.post("/api/verdicts", json=report).json()

    assert second["duplicate"] is True
    assert second["id"] == first["id"]
    assert second["previous_submissions"] == 1
    assert second["url"] == first["url"]

    # A third time counts up rather than piling up rows.
    third = client.post("/api/verdicts", json=report).json()
    assert third["duplicate"] is True
    assert third["previous_submissions"] == 2

    listing = client.get("/api/verdicts").json()
    assert listing["total"] == 1


def test_a_report_with_a_different_content_hash_is_a_new_verdict(
    client: TestClient, report: dict[str, Any]
) -> None:
    first = client.post("/api/verdicts", json=report).json()

    changed = copy.deepcopy(report)
    changed["contentHash"] = "f" * 64
    second = client.post("/api/verdicts", json=changed).json()

    assert second["duplicate"] is False
    assert second["id"] != first["id"]


def test_surface_hash_lookup_finds_the_verdict(client: TestClient, report: dict[str, Any]) -> None:
    submitted = client.post("/api/verdicts", json=report).json()

    response = client.get(f"/api/servers/{report['surfaceHash']}")

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == submitted["id"]
    assert body["server"]["name"] == "misbehaving"


def test_surface_hash_lookup_404s_for_an_unknown_server(client: TestClient) -> None:
    response = client.get("/api/servers/" + "0" * 64)

    assert response.status_code == 404
    assert "detail" in response.json()


def test_listing_returns_the_documented_item_shape(client: TestClient, report: dict[str, Any]) -> None:
    submitted = client.post("/api/verdicts", json=report).json()

    body = client.get("/api/verdicts").json()

    assert body["total"] == 1
    item = body["items"][0]
    assert set(item) == {
        "id",
        "server_name",
        "server_version",
        "grade",
        "summary",
        "tool_count",
        "surface_hash",
        "content_hash",
        "created_at",
        "url",
    }
    assert item["id"] == submitted["id"]
    assert item["server_name"] == "misbehaving"
    assert item["server_version"] == "1.0.0"
    assert item["grade"] == "F"
    assert item["tool_count"] == 5
    assert item["surface_hash"] == report["surfaceHash"]
    assert item["content_hash"] == report["contentHash"]
    assert item["url"] == f"/v/{submitted['id']}"
    assert item["summary"]["critical"] == 1
    assert item["summary"]["total"] == 3


def test_listing_paginates(client: TestClient, report: dict[str, Any]) -> None:
    for index in range(3):
        variant = copy.deepcopy(report)
        variant["surfaceHash"] = f"{index:064x}"
        variant["contentHash"] = f"{index:064x}"
        client.post("/api/verdicts", json=variant)

    body = client.get("/api/verdicts?limit=2&offset=0").json()
    assert body["total"] == 3
    assert len(body["items"]) == 2

    body = client.get("/api/verdicts?limit=2&offset=2").json()
    assert body["total"] == 3
    assert len(body["items"]) == 1


def test_a_malformed_body_is_a_422_not_a_500(client: TestClient) -> None:
    response = client.post(
        "/api/verdicts",
        content=b"{not json at all",
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 422
    assert "detail" in response.json()


def test_a_report_without_the_hashes_is_a_422(client: TestClient, report: dict[str, Any]) -> None:
    broken = copy.deepcopy(report)
    del broken["surfaceHash"]

    response = client.post("/api/verdicts", json=broken)

    assert response.status_code == 422
    assert "surfaceHash" in response.json()["detail"]


def test_a_json_array_is_a_422(client: TestClient) -> None:
    response = client.post(
        "/api/verdicts",
        content=b"[1, 2, 3]",
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 422


def test_a_report_with_missing_optional_fields_is_accepted(
    client: TestClient, report: dict[str, Any]
) -> None:
    minimal = {
        "tool": "canary",
        "version": "0.1.0",
        "generatedAt": "2026-01-01T00:00:00.000Z",
        "target": {"command": "node", "args": [], "url": None},
        "server": {"name": "bare"},
        "toolCount": 0,
        "surfaceHash": "a" * 64,
        "contentHash": "b" * 64,
        "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0, "grade": "A"},
        "findings": [],
        "notes": [],
    }

    response = client.post("/api/verdicts", json=minimal)

    assert response.status_code == 200
    verdict_id = response.json()["id"]

    stored = client.get(f"/api/verdicts/{verdict_id}").json()
    assert "observations" not in stored
    assert "sandbox" not in stored
    assert stored["target"]["url"] is None


def test_a_private_verdict_is_not_listed_but_is_reachable_by_id(
    client: TestClient, report: dict[str, Any]
) -> None:
    private = copy.deepcopy(report)
    private["private"] = True

    response = client.post("/api/verdicts", json=private)
    assert response.status_code == 200
    verdict_id = response.json()["id"]

    listing = client.get("/api/verdicts").json()
    assert listing["total"] == 0
    assert listing["items"] == []

    # The id is the capability: whoever holds it may read the verdict.
    fetched = client.get(f"/api/verdicts/{verdict_id}")
    assert fetched.status_code == 200
    assert fetched.json()["server"]["name"] == "misbehaving"


def test_a_private_verdict_is_not_discoverable_by_surface_hash(
    client: TestClient, report: dict[str, Any]
) -> None:
    private = copy.deepcopy(report)
    private["private"] = True
    client.post("/api/verdicts", json=private)

    assert client.get(f"/api/servers/{report['surfaceHash']}").status_code == 404


def test_public_false_is_treated_as_private(client: TestClient, report: dict[str, Any]) -> None:
    hidden = copy.deepcopy(report)
    hidden["public"] = False

    client.post("/api/verdicts", json=hidden)

    assert client.get("/api/verdicts").json()["total"] == 0


def test_the_visibility_flags_are_not_stored_in_the_report(
    client: TestClient, report: dict[str, Any]
) -> None:
    flagged = copy.deepcopy(report)
    flagged["private"] = True

    verdict_id = client.post("/api/verdicts", json=flagged).json()["id"]

    stored = client.get(f"/api/verdicts/{verdict_id}").json()
    assert "private" not in stored
    assert "public" not in stored


def test_an_oversized_body_is_rejected_with_413(client: TestClient) -> None:
    payload = {
        "surfaceHash": "a" * 64,
        "contentHash": "b" * 64,
        "notes": ["x" * (2 * 1024 * 1024 + 1024)],
    }

    response = client.post("/api/verdicts", json=payload)

    assert response.status_code == 413
    assert "too large" in response.json()["detail"]


def test_an_oversized_chunked_body_is_rejected_with_413(client: TestClient) -> None:
    """A chunked upload has no length to check up front.

    The body is read and measured instead, so the limit holds for clients
    that do not declare a length.
    """

    def chunks():
        yield b'{"surfaceHash":"a","contentHash":"b","notes":["'
        yield b"x" * (2 * 1024 * 1024 + 1024)
        yield b'"]}'

    response = client.post(
        "/api/verdicts",
        content=chunks(),
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 413


def test_a_large_but_legal_report_is_accepted(client: TestClient, report: dict[str, Any]) -> None:
    payload = copy.deepcopy(report)
    payload["notes"] = ["x" * 900_000]

    response = client.post("/api/verdicts", json=payload)

    assert response.status_code == 200


def test_the_grade_follows_the_counts(client: TestClient, report: dict[str, Any]) -> None:
    """A grade that disagrees with the counts is a bug in the report."""
    report["summary"]["grade"] = "A"

    body = client.post("/api/verdicts", json=report).json()

    assert body["grade"] == "F"


def test_a_report_with_findings_but_no_summary_is_summarised(
    client: TestClient, report: dict[str, Any]
) -> None:
    report.pop("summary")

    body = client.post("/api/verdicts", json=report).json()

    # The sample report carries one critical finding.
    assert body["grade"] == "F"
    listed = client.get("/api/verdicts").json()["items"][0]
    assert listed["summary"]["critical"] == 1
    assert listed["summary"]["total"] == 2


def test_healthz(client: TestClient) -> None:
    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"ok": True}


def test_the_api_documents_the_report_body(client: TestClient) -> None:
    """A client that reads the docs should learn what to send."""
    document = client.get("/api/openapi.json").json()

    body = document["paths"]["/api/verdicts"]["post"]["requestBody"]
    schema_name = body["content"]["application/json"]["schema"]["$ref"].rsplit("/", 1)[-1]
    schema = document["components"]["schemas"][schema_name]

    assert schema["required"] == ["surfaceHash", "contentHash"]
    assert "findings" in schema["properties"]
    assert "observations" in schema["properties"]


def test_an_unknown_verdict_id_is_a_404(client: TestClient) -> None:
    assert client.get("/api/verdicts/nope").status_code == 404


def test_the_database_path_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CANARY_REGISTRY_DB", "/tmp/somewhere/registry.db")
    assert resolve_db_path() == "/tmp/somewhere/registry.db"

    # An explicit path wins over the environment.
    assert resolve_db_path(":memory:") == ":memory:"

    monkeypatch.delenv("CANARY_REGISTRY_DB")
    assert resolve_db_path() == str(DEFAULT_DB_PATH)
