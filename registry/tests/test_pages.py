"""The HTML pages.

Two things are being checked here. The first is that the pages show what
the API holds -- a verdict that is missing from the index is a verdict
nobody will find. The second is that nothing a scanned server wrote into a
report is ever rendered as markup.
"""

from __future__ import annotations

import copy
from typing import Any

from fastapi.testclient import TestClient

HOSTILE = "<script>alert(1)</script>"


def test_the_index_lists_a_public_verdict(client: TestClient, report: dict[str, Any]) -> None:
    verdict_id = client.post("/api/verdicts", json=report).json()["id"]

    response = client.get("/")

    assert response.status_code == 200
    html = response.text
    assert "misbehaving" in html
    assert "1.0.0" in html
    assert f"/v/{verdict_id}" in html
    assert "F" in html


def test_the_index_does_not_list_a_private_verdict(client: TestClient, report: dict[str, Any]) -> None:
    private = copy.deepcopy(report)
    private["server"]["name"] = "secret-server"
    private["private"] = True

    client.post("/api/verdicts", json=private)

    html = client.get("/").text
    assert "secret-server" not in html


def test_the_index_explains_the_grades_and_links_the_api(client: TestClient) -> None:
    html = client.get("/").text

    assert "What the grades mean" in html
    assert 'name="description"' in html
    assert "/api/verdicts" in html


def test_the_verdict_page_shows_the_findings(client: TestClient, report: dict[str, Any]) -> None:
    verdict_id = client.post("/api/verdicts", json=report).json()["id"]

    html = client.get(f"/v/{verdict_id}").text

    assert "misbehaving" in html
    assert "Tool returned the contents of a credential file" in html
    assert "secret-echo" in html
    assert "read_aws_credentials" in html
    assert "CRITICAL" in html
    # The observed-behaviour table is present because the report has observations.
    assert "clean_up" in html
    assert "bubblewrap" in html
    # And a copy-pasteable copy of the report itself.
    assert f"/api/verdicts/{verdict_id}" in html
    assert "&#34;surfaceHash&#34;" in html
    assert report["surfaceHash"] in html


def test_the_verdict_page_escapes_hostile_strings(client: TestClient, report: dict[str, Any]) -> None:
    hostile = copy.deepcopy(report)
    hostile["findings"][0]["title"] = HOSTILE
    hostile["findings"][0]["detail"] = HOSTILE
    hostile["findings"][0]["remediation"] = HOSTILE
    hostile["findings"][0]["matched"]["evidence"] = HOSTILE
    hostile["server"]["name"] = HOSTILE

    verdict_id = client.post("/api/verdicts", json=hostile).json()["id"]

    html = client.get(f"/v/{verdict_id}").text

    assert HOSTILE not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_the_verdict_page_strips_control_characters(client: TestClient, report: dict[str, Any]) -> None:
    noisy = copy.deepcopy(report)
    noisy["findings"][0]["title"] = "clean\x00 title\x07 here"

    verdict_id = client.post("/api/verdicts", json=noisy).json()["id"]

    html = client.get(f"/v/{verdict_id}").text

    assert "\x00" not in html
    assert "\x07" not in html
    assert "clean title here" in html


def test_an_unknown_verdict_page_is_a_404(client: TestClient) -> None:
    response = client.get("/v/does-not-exist")

    assert response.status_code == 404


def test_the_verdict_page_links_to_the_machine_readable_form(
    client: TestClient, report: dict[str, Any]
) -> None:
    verdict_id = client.post("/api/verdicts", json=report).json()["id"]

    html = client.get(f"/v/{verdict_id}").text

    assert f'href="/api/verdicts/{verdict_id}"' in html
