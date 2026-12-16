"""Adversarial security stress tests (benign synthetic inputs only).

Verifies defense-in-depth across:
- DNS rebinding (Host header allowlist)
- Cross-origin CSRF & missing X-Kairos-Token
- Zip bombs & Zip Slip path traversal in quarantine bundles
- Allowed intake root enforcement & non-regular file rejection
- Loopback-only server binding & Ollama redirect blocking
- Markdown fence breakout neutralization & CLI smoke test
"""

from __future__ import annotations

import io
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from kairos_triage.llm_explainer import _NoRedirectHandler
from kairos_triage.server import create_app, run_server
from kairos_triage.triage import (
    analyze_bytes,
    inspect_quarantine_bundle,
    render_markdown_report,
)


def test_dns_rebinding_blocked(tmp_path: Path):
    app = create_app(cases_dir=tmp_path / "cases")
    client = TestClient(app)
    res = client.get("/api/health", headers={"Host": "evil.attacker.com:8787"})
    assert res.status_code == 403
    assert "non-loopback Host" in res.json()["detail"]


def test_csrf_missing_token_and_cross_origin_blocked(tmp_path: Path):
    app = create_app(cases_dir=tmp_path / "cases")
    client = TestClient(app)

    # Missing CSRF token
    res_no_tok = client.post(
        "/api/triage/upload",
        files={"file": ("benign.txt", b"hello", "text/plain")},
    )
    assert res_no_tok.status_code == 403
    assert "X-Kairos-Token" in res_no_tok.json()["detail"]

    # Cross-origin Origin header even with valid token
    res_cross = client.post(
        "/api/triage/upload",
        headers={
            "X-Kairos-Token": app.state.csrf_token,
            "Origin": "https://evil.attacker.com",
        },
        files={"file": ("benign.txt", b"hello", "text/plain")},
    )
    assert res_cross.status_code == 403
    assert "cross-origin" in res_cross.json()["detail"]


def test_zip_bomb_and_zip_slip_safely_contained():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        # Synthetic 11 MiB zero-filled member compresses to ~11 KiB (exceeds 10 MiB single-member cap)
        zf.writestr("bomb.bin", b"\x00" * (11 * 1024 * 1024))
        # Zip-slip traversal member name
        zf.writestr("../../etc/cron.d/synthetic_slip", b"benign text")

    res = inspect_quarantine_bundle(buf.getvalue(), "adversarial_bundle.zip")
    assert res["is_bundle"] is True
    assert res["zip_bomb_detected"] is True

    by_name = {m["name"]: m for m in res["members"]}
    assert "read_error" in by_name["bomb.bin"]
    assert by_name["../../etc/cron.d/synthetic_slip"]["suspicious_path"] is True


def test_allowed_intake_roots_and_directory_rejected(tmp_path: Path):
    quarantine_dir = tmp_path / "quarantine"
    outside_dir = tmp_path / "outside"
    quarantine_dir.mkdir()
    outside_dir.mkdir()

    inside_file = quarantine_dir / "ok.txt"
    inside_file.write_text("benign inside quarantine", encoding="utf-8")
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text("do not read", encoding="utf-8")

    app = create_app(
        cases_dir=tmp_path / "cases",
        allowed_intake_roots=[quarantine_dir],
    )
    client = TestClient(app)
    headers = {"X-Kairos-Token": app.state.csrf_token}

    ok = client.post("/api/triage/path", headers=headers, json={"path": str(inside_file), "enable_capa": False})
    assert ok.status_code == 200

    blocked = client.post("/api/triage/path", headers=headers, json={"path": str(outside_file), "enable_capa": False})
    assert blocked.status_code == 403

    # Directory is not a regular file
    dir_res = client.post("/api/triage/path", headers=headers, json={"path": str(quarantine_dir), "enable_capa": False})
    assert dir_res.status_code in {400, 403}


def test_non_loopback_bind_refused():
    with pytest.raises(ValueError, match="loopback"):
        run_server(host="0.0.0.0", port=8787)


def test_ollama_redirect_handler_blocks_redirects():
    handler = _NoRedirectHandler()
    req = urllib.request.Request("http://127.0.0.1:11434/api/generate")
    with pytest.raises(urllib.error.HTTPError, match="Refused HTTP redirect"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://evil.attacker.com/steal")


def test_markdown_fence_breakout_neutralized():
    payload = b"prefix\n```python\nimport os\n```\nsuffix\n"
    report = analyze_bytes(payload, filename="fence_test.txt", yara_rules_path=None, enable_capa=False)
    md = render_markdown_report(report)
    # Only the single opening ```text and single closing ``` should exist
    assert md.count("```") == 2


def test_cli_entrypoint_smoke(tmp_path: Path):
    repo_root = Path(__file__).resolve().parent.parent
    sample = tmp_path / "cli_benign.txt"
    sample.write_text("benign cli smoke test\n", encoding="utf-8")

    ver = subprocess.run(
        [sys.executable, str(repo_root / "kairos.py"), "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver.returncode == 0
    assert "kairos-triage" in ver.stdout

    run = subprocess.run(
        [
            sys.executable,
            str(repo_root / "kairos.py"),
            "triage",
            str(sample),
            "--cases-dir",
            str(tmp_path / "cases"),
            "--no-capa",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0
    assert "Case ID" in run.stdout
