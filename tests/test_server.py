"""FastAPI loopback server tests using benign synthetic artifacts only."""

from __future__ import annotations

import urllib.error
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from kairos_triage.server import create_app


def _make_client(tmp_path: Path, **kwargs) -> tuple[TestClient, dict[str, str]]:
    app = create_app(cases_dir=tmp_path / "cases", **kwargs)
    headers = {"X-Kairos-Token": app.state.csrf_token}
    return TestClient(app), headers


def test_ui_serves_graphite_theme_and_csp(tmp_path: Path):
    client, _ = _make_client(tmp_path)
    res = client.get("/")
    assert res.status_code == 200
    assert "Content-Security-Policy" in res.headers
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]

    html = res.text
    for expected in (
        "#232427",
        "#2c2d30",
        "#7fb2e5",
        "#386ba1",
        "1. Intake",
        "2. Static Triage",
        "3. YARA &amp; CAPA",
        "4. Strings &amp; Imports",
        "5. Local LLM Summary",
        "6. Case Export",
        "data:image/svg+xml",
        'meta name="kairos-token"',
    ):
        assert expected in html
    assert "%%KAIROS-TOKEN%%" not in html


def test_health_endpoint(tmp_path: Path):
    client, _ = _make_client(tmp_path)
    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
        with patch("kairos_triage.llm_explainer._loopback_urlopen", side_effect=urllib.error.URLError("offline")):
            res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["offline_first"] is True
    assert body["static_only"] is True
    assert "tools" in body
    assert body["ollama"]["reachable"] is False


def test_upload_triage_export_and_explain_flow(tmp_path: Path):
    client, headers = _make_client(tmp_path)

    # 1. Upload benign synthetic script
    sample_bytes = b"#!/bin/sh\necho 'Test URL http://192.168.56.20/ping'\n"
    res = client.post(
        "/api/triage/upload",
        headers=headers,
        files={"file": ("benign_check.sh", sample_bytes, "application/octet-stream")},
        data={"enable_capa": "false"},
    )
    assert res.status_code == 200
    report = res.json()
    case_id = report["case_id"]
    assert report["static_only"] is True
    assert report["artifact"]["file_type"]["category"] == "Script"
    assert "http://192.168.56.20/ping" in report["strings"]["urls"]

    # 2. Verify saved case files under tmp_path/cases/<case_id>/
    assert (tmp_path / "cases" / case_id / "report.json").is_file()
    assert (tmp_path / "cases" / case_id / "report.md").is_file()

    # 3. List & retrieve case
    list_res = client.get("/api/cases")
    assert list_res.status_code == 200
    assert any(c["case_id"] == case_id for c in list_res.json()["cases"])

    get_res = client.get(f"/api/cases/{case_id}")
    assert get_res.status_code == 200
    assert get_res.json()["case_id"] == case_id

    # 4. Export JSON and Markdown
    exp_json = client.get(f"/api/cases/{case_id}/export/json")
    assert exp_json.status_code == 200
    assert exp_json.json()["case_id"] == case_id

    exp_md = client.get(f"/api/cases/{case_id}/export/markdown")
    assert exp_md.status_code == 200
    assert f"# Kairos Triage Report — `{case_id}`" in exp_md.text

    # 5. Run hijack-proof local LLM explainer (mocked offline fallback)
    with patch("kairos_triage.llm_explainer._loopback_urlopen", side_effect=urllib.error.URLError("offline")):
        exp_llm = client.post(
            f"/api/cases/{case_id}/explain",
            headers=headers,
            json={"model": "llama3.2"},
        )
    assert exp_llm.status_code == 200
    llm_body = exp_llm.json()
    assert llm_body["tools_enabled"] is False
    assert "Likely Behavior" in llm_body["explanation"]

    # Verify explanation persisted into Markdown export
    md_after = client.get(f"/api/cases/{case_id}/markdown")
    assert "## Local LLM Triage Summary (Read-Only)" in md_after.text


def test_local_path_intake_and_invalid_case_id(tmp_path: Path):
    client, headers = _make_client(tmp_path)
    sample = tmp_path / "quarantined_benign.txt"
    sample.write_text("Benign quarantined artifact for read-only path intake.\n", encoding="utf-8")

    res = client.post(
        "/api/triage/path",
        headers=headers,
        json={"path": str(sample), "enable_capa": False},
    )
    assert res.status_code == 200
    assert res.json()["artifact"]["filename"] == "quarantined_benign.txt"

    bad = client.get("/api/cases/invalid$case!")
    assert bad.status_code == 400
