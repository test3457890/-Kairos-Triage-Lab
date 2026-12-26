# Changelog

All notable unreleased engineering changes are recorded below.

## Unreleased (branch `feature/offline-triage-lessons`)

- **Offline evidence-triage lessons (`kairos_triage/lessons.py`).** Added 3 benign, deterministic, bounded (< 4 KiB) synthetic training lessons teaching SHA-256 verification, magic-byte provenance, entropy false-positive awareness, and untrusted telemetry / prompt-injection boundaries.
- **Deterministic fallback & grading.** Lesson cases generate deterministic offline fallback summaries without requiring Ollama (`tools_enabled: false`), keep instructor notes separate from learner listings, and score report completeness (0–100) while flagging unsafe host-execution wording and overbroad detection claims.
- **CLI & loopback API.** Added `kairos lessons` (`--list`, `--start`, `--instructor`) and `/api/lessons` routes protected by the existing Host allowlist, Origin check, `X-Kairos-Token` CSRF guard, and strict CSP.
- **Tests & docs.** Added `tests/test_lessons.py`, `docs/TRIAGE-LESSONS-GUIDE.md`, `docs/AI-HANDOFF.md`, and README pointer.
