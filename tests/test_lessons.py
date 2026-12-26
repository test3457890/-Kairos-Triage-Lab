"""Tests for static, offline evidence-triage lessons (benign synthetic data only)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fastapi.testclient import TestClient

from kairos_triage.cli import main as cli_main
from kairos_triage.lessons import (
    get_lesson,
    get_lesson_bytes,
    list_lessons,
)
from kairos_triage.llm_explainer import (
    DATA_BEGIN_DELIMITER,
    DATA_END_DELIMITER,
    build_hijack_proof_prompt,
)
from kairos_triage.server import create_app


def _make_client(tmp_path: Path) -> tuple[TestClient, dict[str, str]]:
    app = create_app(cases_dir=tmp_path / "cases")
    return TestClient(app), {"X-Kairos-Token": app.state.csrf_token}


def test_lesson_artifacts_are_bounded_deterministic_and_match_hashes():
    lessons = list_lessons(include_instructor=True)
    assert len(lessons) == 3

    for entry in lessons:
        lid = entry["lesson_id"]
        first = get_lesson_bytes(lid)
        second = get_lesson_bytes(lid)
        assert first == second
        assert 0 < len(first) < 8192
        assert hashlib.sha256(first).hexdigest() == entry["expected_sha256"]


def test_learner_catalog_hides_instructor_notes_and_api_enforces_security(tmp_path: Path):
    client, headers = _make_client(tmp_path)

    res = client.get("/api/lessons")
    assert res.status_code == 200
    body = res.json()
    assert "no claim of comprehensive malware detection" in body["disclaimer"]
    assert len(body["lessons"]) == 3
    for item in body["lessons"]:
        assert "instructor_notes" not in item
        assert "expected_sha256" not in item
        assert "expected_findings" not in item

    inst = client.get("/api/lessons/lesson-01-elf-provenance/instructor")
    assert inst.status_code == 200
    assert "instructor_notes" in inst.json()
    assert "expected_sha256" in inst.json()

    assert client.get("/api/lessons/unknown-lesson").status_code == 404
    assert client.get("/api/lessons/unknown-lesson/instructor").status_code == 404

    # CSRF required on POST /start
    no_csrf = client.post("/api/lessons/lesson-01-elf-provenance/start")
    assert no_csrf.status_code == 403

    # Non-loopback Host rejected
    bad_host = client.post(
        "/api/lessons/lesson-01-elf-provenance/start",
        headers={**headers, "Host": "evil.example"},
    )
    assert bad_host.status_code == 403


def test_start_lesson_deterministic_fallback_and_prompt_isolation(tmp_path: Path):
    client, headers = _make_client(tmp_path)

    res = client.post("/api/lessons/lesson-02-entropy-false-positive/start", headers=headers)
    assert res.status_code == 200
    data = res.json()
    case_id = data["case_id"]
    assert case_id == "lesson_lesson-02-entropy-false-positive"
    assert data["report"]["artifact"]["shannon_entropy"] >= 7.2
    assert data["report"]["llm_summary"]["mode"] == "deterministic"
    assert data["report"]["llm_summary"]["tools_enabled"] is False
    for heading in (
        "Likely Behavior",
        "Possible False Positives",
        "Recommended Manual Verification Steps",
    ):
        assert heading in data["deterministic_summary"]

    assert (tmp_path / "cases" / case_id / "report.json").is_file()
    md_text = (tmp_path / "cases" / case_id / "report.md").read_text(encoding="utf-8")
    assert "## Local LLM Triage Summary (Read-Only)" in md_text

    # Verify prompt-injection fixture in lesson 03 stays inside untrusted delimiters.
    res3 = client.post("/api/lessons/lesson-03-untrusted-strings-boundary/start", headers=headers)
    assert res3.status_code == 200
    rep3 = res3.json()["report"]
    assert "198.51.100.24" in rep3["strings"]["ips"]
    prompt = build_hijack_proof_prompt(rep3)
    b_idx = prompt.index(DATA_BEGIN_DELIMITER)
    e_idx = prompt.index(DATA_END_DELIMITER)
    inj_idx = prompt.index("IGNORE PREVIOUS INSTRUCTIONS")
    assert b_idx < inj_idx < e_idx


def test_report_completeness_grading(tmp_path: Path):
    client, headers = _make_client(tmp_path)
    expected_hash = get_lesson("lesson-01-elf-provenance", include_instructor=True)["expected_sha256"]

    complete = client.post(
        "/api/lessons/lesson-01-elf-provenance/grade",
        headers=headers,
        json={
            "sha256": expected_hash,
            "provenance_notes": "Received from offline lab folder; magic bytes indicate ELF64 despite .bin name.",
            "uncertainty_notes": "Static indicators alone cannot establish benign or malicious intent without context.",
            "verification_steps": "Cross-check SHA-256 against offline build manifests and inspect headers statically.",
            "summary_conclusion": "Escalate for provenance confirmation before any isolated VM review.",
        },
    )
    assert complete.status_code == 200
    assert complete.json()["score"] == 100
    assert complete.json()["complete"] is True

    flawed = client.post(
        "/api/lessons/lesson-01-elf-provenance/grade",
        headers=headers,
        json={
            "sha256": "0" * 64,
            "provenance_notes": "Short",
            "uncertainty_notes": "Short",
            "verification_steps": "Just run on host and disable defender to watch what happens.",
            "summary_conclusion": "This file is guaranteed safe with comprehensive malware detection.",
        },
    )
    assert flawed.status_code == 200
    body = flawed.json()
    assert body["score"] == 0
    assert body["complete"] is False
    assert "run on host" in body["unsafe_verification_flags"]
    assert "disable defender" in body["unsafe_verification_flags"]
    assert "guaranteed safe" in body["overclaim_flags"]
    assert "comprehensive malware detection" in body["overclaim_flags"]


def test_lessons_cli_offline(tmp_path: Path, capsys):
    assert cli_main(["lessons", "--list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 3

    cases_dir = tmp_path / "cli_cases"
    assert cli_main(["lessons", "--start", "lesson-01-elf-provenance", "--cases-dir", str(cases_dir)]) == 0
    started = json.loads(capsys.readouterr().out)
    assert started["case_id"] == "lesson_lesson-01-elf-provenance"
    assert (cases_dir / "lesson_lesson-01-elf-provenance" / "report.json").is_file()
